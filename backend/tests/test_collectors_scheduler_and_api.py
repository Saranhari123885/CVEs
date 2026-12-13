"""Tests for Collectors (mocked HTTP, 304 ETag, API failures), Scheduler Recovery, RBAC & Audit Logs."""

import httpx
from sqlalchemy import select

from app.collectors.cisa_kev import CISAKEVCollector
from app.collectors.manager import ensure_sources_seeded, run_all_collectors
from app.models.cve import CVE, VulnerabilitySource
from app.models.system import AuditLog, SyncJob
from app.scheduler.monitor import execute_monitoring_cycle


def test_collector_cisa_kev_etag_and_error_handling(db_session):
    ensure_sources_seeded(db_session)
    db_session.commit()

    # 1. Mock healthy KEV feed with ETag
    kev_payload = {
        "catalogVersion": "2026.12.06",
        "vulnerabilities": [
            {
                "cveID": "CVE-TEST-2099-0020",
                "vendorProject": "OpenSSL",
                "product": "OpenSSL",
                "vulnerabilityName": "[SYNTHETIC TEST FIXTURE] KEV Collector Test",
                "dateAdded": "2026-12-01",
                "shortDescription": "Synthetic KEV feed entry for unit testing.",
                "dueDate": "2026-12-21",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if request.headers.get("If-None-Match") == '"kev-v1"':
            return httpx.Response(304)
        return httpx.Response(200, json=kev_payload, headers={"ETag": '"kev-v1"'})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    col = CISAKEVCollector(client=client)
    res = run_all_collectors(db_session, only_sources=["CISA_KEV"], collectors_override=[col])
    db_session.commit()
    assert res["CISA_KEV"]["status"] == "HEALTHY"
    assert res["CISA_KEV"]["cves_processed"] == 1
    assert db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-TEST-2099-0020")).is_kev is True

    # 2. Second poll sends If-None-Match and receives 304 NOT_MODIFIED
    res2 = run_all_collectors(db_session, only_sources=["CISA_KEV"], collectors_override=[col])
    db_session.commit()
    assert res2["CISA_KEV"]["status"] == "NOT_MODIFIED"

    # 3. Simulated upstream 503 failure marks source ERROR and increments consecutive_failures
    err_client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    err_col = CISAKEVCollector(client=err_client)
    err_col.max_retries = 1
    res3 = run_all_collectors(db_session, only_sources=["CISA_KEV"], collectors_override=[err_col])
    db_session.commit()
    assert res3["CISA_KEV"]["status"] == "ERROR"
    src = db_session.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == "CISA_KEV"))
    assert src.consecutive_failures == 1


def test_scheduler_recovers_stale_running_jobs(db_session, monkeypatch):
    # Insert a stale RUNNING job simulating a crash before restart
    stale = SyncJob(job_uid="SYNC-STALE-001", trigger_type="SCHEDULED", source_name="ALL", status="RUNNING")
    db_session.add(stale)
    db_session.commit()

    # Patch run_all_collectors & session_scope to use test session safely
    from contextlib import contextmanager
    import app.scheduler.monitor as mon

    @contextmanager
    def _test_scope():
        yield db_session

    monkeypatch.setattr(mon, "session_scope", _test_scope)
    monkeypatch.setattr(mon, "run_all_collectors", lambda db, **kwargs: {"CISA_KEV": {"status": "NOT_MODIFIED", "cves_processed": 0}})

    res = execute_monitoring_cycle(trigger_type="RECOVERY")
    assert res["status"] == "COMPLETED"
    refreshed_stale = db_session.scalar(select(SyncJob).where(SyncJob.job_uid == "SYNC-STALE-001"))
    assert refreshed_stale.status == "FAILED"
    assert "recovery" in (refreshed_stale.error_summary or "").lower()


def test_rbac_authorization_and_audit_logging(client, auth_headers, db_session):
    # Unauthenticated request must return 401
    r_unauth = client.get("/api/v1/dashboard/overview")
    assert r_unauth.status_code == 401

    # Read-only Auditor can view overview, but CANNOT import inventory or add recipients
    r_aud_ok = client.get("/api/v1/dashboard/overview", headers=auth_headers["auditor"])
    assert r_aud_ok.status_code == 200

    r_aud_forbid = client.post(
        "/api/v1/settings/recipients",
        headers=auth_headers["auditor"],
        json={"full_name": "X", "whatsapp_number_e164": "+15559990000", "min_priority": "P1"},
    )
    assert r_aud_forbid.status_code == 403

    # Analyst cannot add WhatsApp recipients (Admin only), but CAN import inventory
    r_ana_forbid = client.post(
        "/api/v1/settings/recipients",
        headers=auth_headers["analyst"],
        json={"full_name": "X", "whatsapp_number_e164": "+15559990000", "min_priority": "P1"},
    )
    assert r_ana_forbid.status_code == 403

    r_ana_import = client.post(
        "/api/v1/inventory/import",
        headers=auth_headers["analyst"],
        files={"file": ("sample.txt", b"openssl\nnginx\n", "text/plain")},
    )
    assert r_ana_import.status_code == 200
    assert r_ana_import.json()["unique_technologies_added"] == 2

    # Admin CAN add WhatsApp recipient and action is recorded in AuditLog
    r_adm_ok = client.post(
        "/api/v1/settings/recipients",
        headers=auth_headers["admin"],
        json={"full_name": "SecOps Lead", "whatsapp_number_e164": "+15559990000", "min_priority": "P1"},
    )
    assert r_adm_ok.status_code == 200
    assert r_adm_ok.json()["whatsapp_number_masked"].endswith("000")
    assert "*" in r_adm_ok.json()["whatsapp_number_masked"]

    logs = db_session.scalars(select(AuditLog)).all()
    actions = {entry.action for entry in logs}
    assert "IMPORT_INVENTORY" in actions
    assert "ADD_WHATSAPP_RECIPIENT" in actions


def test_whatsapp_webhook_verification_signature_and_production_config_guard(client, db_session, monkeypatch):
    import hashlib
    import hmac
    import json
    import pytest
    from app.core.config import Settings, get_settings
    from app.models.alerts import Alert, AlertDelivery
    from app.models.cve import CVE
    from app.models.inventory import Technology
    from app.models.matching import TechnologyCVEMatch

    # 1. Production Settings fail-safe validation
    with pytest.raises(ValueError, match="PRODUCTION SAFETY ERROR"):
        Settings(APP_ENV="production", DATABASE_URL="sqlite:///./x.db")

    # 2. Webhook GET challenge verification
    monkeypatch.setenv("WHATSAPP_WEBHOOK_VERIFY_TOKEN", "verify-tok-123")
    monkeypatch.setenv("WHATSAPP_APP_SECRET", "app-secret-xyz")
    get_settings.cache_clear()
    try:
        r_ver = client.get("/api/v1/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=verify-tok-123&hub.challenge=987654")
        assert r_ver.status_code == 200
        assert r_ver.text == "987654"

        # Seed delivery to update via signed webhook POST
        t = Technology(original_name="curl", normalized_name="curl")
        c = CVE(cve_id="CVE-TEST-2099-0099", title="Test", description="Test")
        db_session.add_all([t, c])
        db_session.flush()
        m = TechnologyCVEMatch(technology_id=t.id, cve_pk=c.id, match_classification="POTENTIAL_MATCH", match_method="EXACT", rationale="test")
        db_session.add(m)
        db_session.flush()
        a = Alert(alert_uid="ALT-WH-1", fingerprint="fp-wh-1", match_id=m.id, cve_id=c.cve_id, technology_name="curl", priority_level="P2", match_classification="POTENTIAL_MATCH", trigger_reason="NEW")
        db_session.add(a)
        db_session.flush()
        d = AlertDelivery(alert_id=a.id, channel="WHATSAPP", delivery_mode="live", status="SENT", provider_message_id="wamid.wh.1", rendered_message="msg")
        db_session.add(d)
        db_session.commit()

        wh_body = json.dumps({
            "entry": [{"changes": [{"value": {"statuses": [{"id": "wamid.wh.1", "status": "delivered"}]}}]}]
        }).encode("utf-8")
        sig = "sha256=" + hmac.new(b"app-secret-xyz", wh_body, hashlib.sha256).hexdigest()

        r_bad_sig = client.post("/api/v1/webhooks/whatsapp", content=wh_body, headers={"X-Hub-Signature-256": "sha256=deadbeef"})
        assert r_bad_sig.status_code == 401

        r_ok_sig = client.post("/api/v1/webhooks/whatsapp", content=wh_body, headers={"X-Hub-Signature-256": sig})
        assert r_ok_sig.status_code == 200
        assert r_ok_sig.json()["updated"] == 1
        db_session.refresh(d)
        assert d.status == "DELIVERED"
    finally:
        get_settings.cache_clear()


def test_upsert_cve_naive_vs_aware_last_modified_sqlite(db_session):
    from datetime import datetime, timezone
    from app.collectors.base import NormalizedCVE, upsert_normalized_cve

    # Existing CVE with naive last_modified_at (typical of SQLite DateTime read-back)
    naive_dt = datetime(2026, 12, 1, 10, 0, 0)
    db_session.add(
        CVE(
            cve_id="CVE-2026-99111",
            title="Naive Timestamp Test",
            description="Existing record",
            last_modified_at=naive_dt,
            primary_source_name="NVD",
        )
    )
    db_session.commit()

    # Re-ingesting with timezone-aware UTC timestamp must update cleanly without TypeError
    aware_newer = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
    updated = upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-99111",
            title="Naive Timestamp Test",
            description="Updated record",
            primary_source_name="NVD",
            last_modified_at=aware_newer,
        ),
    )
    db_session.commit()
    assert updated.last_modified_at is not None

