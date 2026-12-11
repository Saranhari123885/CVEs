"""Tests for Live Meta WhatsApp Cloud API Integration, Startup Safety, Retries, Cooldown & Webhooks."""

import hashlib
import hmac
import json

import httpx
import pytest
from sqlalchemy import select

from app.collectors.base import NormalizedAffectedProduct, NormalizedCVE, upsert_normalized_cve
from app.core.config import Settings
from app.matching.engine import run_matching_engine
from app.models.alerts import Alert, AlertDelivery, SecurityRecipient
from app.notifications.alert_service import process_alerts_and_notifications
from app.notifications.whatsapp import WhatsAppCloudClient, hash_phone_number, mask_phone_number
from app.risk.engine import run_risk_prioritization
from app.services.inventory_importer import import_inventory_bytes


def test_live_startup_fails_without_mock_fallback():
    s1 = Settings(WHATSAPP_MODE="live", WHATSAPP_LIVE_AUTHORIZED=False)
    with pytest.raises(RuntimeError, match="Refusing to silently fall back to mock mode"):
        s1.validate_live_whatsapp_startup()

    with pytest.raises((ValueError, RuntimeError), match="WHATSAPP_"):
        s2 = Settings(WHATSAPP_MODE="live", WHATSAPP_LIVE_AUTHORIZED=True, WHATSAPP_PHONE_NUMBER_ID="", WHATSAPP_ACCESS_TOKEN="")
        s2.validate_live_whatsapp_startup()


def test_live_template_accepted_no_blind_retry_on_401_or_read_timeout(monkeypatch):
    captured_payloads = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"messages": [{"id": "wamid.live.123", "message_status": "accepted"}]})

    c_ok = WhatsAppCloudClient(http_client=httpx.Client(transport=httpx.MockTransport(ok_handler)))
    c_ok.settings.WHATSAPP_MODE = "live"
    c_ok.settings.WHATSAPP_LIVE_AUTHORIZED = True
    c_ok.settings.WHATSAPP_PHONE_NUMBER_ID = "9988776655"
    c_ok.settings.WHATSAPP_ACCESS_TOKEN = "meta-token-test"
    c_ok.settings.WHATSAPP_TEMPLATE_NAME = "cve_security_alert"
    c_ok.settings.WHATSAPP_TEMPLATE_LANG = "en_US"

    res_ok = c_ok.send_text_alert(
        "+919876543210",
        "Alert body",
        template_params=["ALT-1", "P1", "CVE-TEST-1", "openssl", "Potential", "Patch now"],
    )
    assert res_ok.success is True
    assert res_ok.delivery_status == "ACCEPTED"  # Not marked DELIVERED until webhook confirms!
    assert res_ok.provider_message_id == "wamid.live.123"
    assert captured_payloads[0]["type"] == "template"
    assert captured_payloads[0]["template"]["name"] == "cve_security_alert"

    # Invalid credentials (401) -> fails on attempt 1 without retrying blindly
    calls_401 = {"n": 0}

    def err_401(request: httpx.Request) -> httpx.Response:
        calls_401["n"] += 1
        return httpx.Response(401, json={"error": {"message": "Invalid OAuth access token"}})

    c_401 = WhatsAppCloudClient(http_client=httpx.Client(transport=httpx.MockTransport(err_401)))
    c_401.settings = c_ok.settings
    res_401 = c_401.send_text_alert("+919876543210", "Alert body", max_retries=3)
    assert res_401.success is False
    assert res_401.attempts == 1
    assert "Invalid OAuth access token" in (res_401.error_message or "")

    # Ambiguous ReadTimeout -> does NOT retry blindly to avoid duplicates
    calls_timeout = {"n": 0}

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        calls_timeout["n"] += 1
        raise httpx.ReadTimeout("timed out reading response")

    c_to = WhatsAppCloudClient(http_client=httpx.Client(transport=httpx.MockTransport(timeout_handler)))
    c_to.settings = c_ok.settings
    res_to = c_to.send_text_alert("+919876543210", "Alert body", max_retries=3)
    assert res_to.success is False
    assert res_to.delivery_status == "AMBIGUOUS_TIMEOUT"
    assert calls_timeout["n"] == 1


def test_webhook_delivered_read_and_duplicate_event_protection(client, db_session, monkeypatch):
    monkeypatch.setenv("WHATSAPP_APP_SECRET", "meta-app-secret-999")
    from app.core.config import get_settings
    get_settings.cache_clear()
    try:
        t_res = import_inventory_bytes(db_session, b"openssl\n", "inv.txt")
        assert t_res.unique_technologies_added == 1
        upsert_normalized_cve(
            db_session,
            NormalizedCVE(
                cve_id="CVE-TEST-2099-0077",
                title="OpenSSL test",
                description="Test",
                primary_source_name="NVD",
                cvss_score=8.0,
                severity="HIGH",
                affected_products=[
                    NormalizedAffectedProduct(source_name="NVD", vendor="openssl", product="openssl", package_name="openssl", ecosystem="CPE")
                ],
            ),
        )
        db_session.commit()
        run_matching_engine(db_session)
        run_risk_prioritization(db_session)
        db_session.commit()

        alert = Alert(
            alert_uid="ALT-WH-PROG",
            fingerprint="fp-wh-prog",
            match_id=1,
            cve_id="CVE-TEST-2099-0077",
            technology_name="openssl",
            priority_level="P2",
            match_classification="POTENTIAL_MATCH",
            trigger_reason="NEW_MATCH",
        )
        db_session.add(alert)
        db_session.flush()
        delivery = AlertDelivery(
            alert_id=alert.id,
            channel="WHATSAPP",
            delivery_mode="live",
            status="ACCEPTED",
            provider_message_id="wamid.prog.1",
            rendered_message="msg",
            status_history=[{"status": "ACCEPTED", "at": "2026-12-06T10:00:00Z"}],
        )
        db_session.add(delivery)
        db_session.commit()

        def send_wh(status_name: str, ts: str):
            body = json.dumps({
                "entry": [{"changes": [{"value": {"statuses": [{"id": "wamid.prog.1", "status": status_name, "timestamp": ts}]}}]}]
            }).encode("utf-8")
            sig = "sha256=" + hmac.new(b"meta-app-secret-999", body, hashlib.sha256).hexdigest()
            return client.post("/api/v1/webhooks/whatsapp", content=body, headers={"X-Hub-Signature-256": sig})

        r_del = send_wh("delivered", "1700000100")
        assert r_del.status_code == 200
        assert r_del.json()["updated"] == 1
        db_session.refresh(delivery)
        assert delivery.status == "DELIVERED"

        # Duplicate delivered event must be ignored
        r_dup = send_wh("delivered", "1700000100")
        assert r_dup.json()["duplicates_ignored"] == 1
        assert r_dup.json()["updated"] == 0

        # Read event progresses DELIVERED -> READ
        r_read = send_wh("read", "1700000200")
        assert r_read.json()["updated"] == 1
        db_session.refresh(delivery)
        assert delivery.status == "READ"
    finally:
        get_settings.cache_clear()


def test_notification_cooldown_prevents_repeated_same_cve_burst(db_session):
    import_inventory_bytes(db_session, b"openssl\nlibssl3\n", "inv.txt")
    phone = "+919876543211"
    db_session.add(
        SecurityRecipient(
            full_name="Primary Owner",
            whatsapp_number_masked=mask_phone_number(phone),
            whatsapp_number_hash=hash_phone_number(phone),
            whatsapp_number_e164=phone,
            min_priority="P2",
            is_allowlisted=True,
        )
    )
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-TEST-2099-0088",
            title="OpenSSL cooldown test",
            description="Test",
            primary_source_name="NVD",
            cvss_score=8.5,
            severity="HIGH",
            affected_products=[
                NormalizedAffectedProduct(source_name="NVD", vendor="openssl", product="openssl", package_name="openssl", ecosystem="CPE")
            ],
        ),
    )
    db_session.commit()
    run_matching_engine(db_session)
    run_risk_prioritization(db_session)
    res = process_alerts_and_notifications(db_session)
    db_session.commit()

    # Two alerts created (openssl + libssl3), but cooldown allows only 1 notification for the same CVE within 60m
    assert res["alerts_created"] == 2
    assert res["notifications_sent"] == 1


def test_manual_alert_dispatch_endpoint_and_no_cross_mode_test_retry(client, auth_headers, db_session):
    from app.models.alerts import Alert, AlertDelivery
    from app.models.cve import CVE
    from app.models.inventory import Technology
    from app.models.matching import TechnologyCVEMatch

    # Create recipient
    client.post(
        "/api/v1/settings/recipients",
        headers=auth_headers["admin"],
        json={"full_name": "Hari", "whatsapp_number_e164": "+919876543210", "min_priority": "P4"},
    )

    # Seed failed mock test row (alert_id=None) -> must NOT be retried by process_alerts_and_notifications
    db_session.add(
        AlertDelivery(
            alert_id=None,
            test_alert_ref="TEST-OLD-MOCK",
            recipient_id=1,
            channel="WHATSAPP",
            delivery_mode="mock",
            status="FAILED",
            attempt_count=1,
            rendered_message="old mock fail",
        )
    )
    t = Technology(original_name="openssl", normalized_name="openssl")
    c = CVE(cve_id="CVE-TEST-2099-0055", title="Test", description="Test")
    db_session.add_all([t, c])
    db_session.flush()
    m = TechnologyCVEMatch(technology_id=t.id, cve_pk=c.id, match_classification="POTENTIAL_MATCH", match_method="EXACT", rationale="r")
    db_session.add(m)
    db_session.flush()
    a = Alert(
        alert_uid="ALT-MAN-1",
        fingerprint="fp-man-1",
        match_id=m.id,
        cve_id=c.cve_id,
        technology_name="openssl",
        priority_level="P2",
        match_classification="POTENTIAL_MATCH",
        trigger_reason="NEW_MATCH",
        summary_payload={"severity": "HIGH", "cvss_score": 8.0, "version_verification_status": "MISSING"},
    )
    db_session.add(a)
    db_session.commit()

    # Manual alert dispatch in mock mode succeeds and records MOCK / NOT SENT
    r_disp = client.post("/api/v1/alerts/ALT-MAN-1/send-whatsapp", headers=auth_headers["admin"])
    assert r_disp.status_code == 200
    assert r_disp.json()["deliveries"][0]["status"] == "MOCK / NOT SENT"

    # Old mock test row remains untouched (attempt_count == 1)
    old_test = db_session.scalar(select(AlertDelivery).where(AlertDelivery.test_alert_ref == "TEST-OLD-MOCK"))
    assert old_test.attempt_count == 1


def test_meta_configuration_and_template_verification(client, auth_headers):
    # 1. Missing credentials reports exact blockers via API without exposing secrets
    r_api = client.post("/api/v1/settings/whatsapp/verify-meta", headers=auth_headers["admin"])
    assert r_api.status_code == 200
    assert r_api.json()["ready"] is False
    assert any("WHATSAPP_PHONE_NUMBER_ID" in b for b in r_api.json()["blockers"])

    # Non-admin blocked (403)
    r_forbid = client.post("/api/v1/settings/whatsapp/verify-meta", headers=auth_headers["analyst"])
    assert r_forbid.status_code == 403

    # 2. Mocked Meta Graph API returning valid sender + WABA phone ownership + APPROVED 6-var template
    def meta_ok(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if "/phone_numbers" in u:
            return httpx.Response(200, json={"data": [{"id": "9988776655"}]})
        if "/message_templates" in u:
            return httpx.Response(200, json={
                "data": [{
                    "name": "cve_security_alert",
                    "language": "en_US",
                    "status": "APPROVED",
                    "components": [{"type": "BODY", "text": "{{1}} {{2}} {{3}} {{4}} {{5}} {{6}}"}],
                }]
            })
        return httpx.Response(200, json={
            "display_phone_number": "+1 555-123-4567",
            "verified_name": "TechStack SecOps",
            "quality_rating": "GREEN",
        })

    c_ok = WhatsAppCloudClient(http_client=httpx.Client(transport=httpx.MockTransport(meta_ok)))
    c_ok.settings.WHATSAPP_API_VERSION = "v21.0"
    c_ok.settings.WHATSAPP_BUSINESS_ACCOUNT_ID = "1122334455"
    c_ok.settings.WHATSAPP_PHONE_NUMBER_ID = "9988776655"
    c_ok.settings.WHATSAPP_ACCESS_TOKEN = "meta-secret-token"
    c_ok.settings.WHATSAPP_TEMPLATE_NAME = "cve_security_alert"
    c_ok.settings.WHATSAPP_TEMPLATE_LANG = "en_US"

    res_ok = c_ok.verify_meta_configuration()
    assert res_ok["ready"] is True
    assert res_ok["sender_verified"] is True
    assert res_ok["template_verified"] is True
    assert res_ok["template_info"]["parameter_count"] == 6
    assert "meta-secret-token" not in str(res_ok)
    assert "v21.0" in (res_ok["api_version_warning"] or "")

    # 3. Unapproved template (PENDING) or mismatched WABA ownership must block readiness
    def meta_pending(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if "/phone_numbers" in u:
            return httpx.Response(200, json={"data": [{"id": "9988776655"}]})
        if "/message_templates" in u:
            return httpx.Response(200, json={
                "data": [{
                    "name": "cve_security_alert",
                    "language": "en_US",
                    "status": "PENDING",
                    "components": [{"type": "BODY", "text": "{{1}} {{2}} {{3}} {{4}} {{5}} {{6}}"}],
                }]
            })
        return httpx.Response(200, json={"display_phone_number": "+1 555-123-4567", "verified_name": "SecOps"})

    c_pend = WhatsAppCloudClient(http_client=httpx.Client(transport=httpx.MockTransport(meta_pending)))
    c_pend.settings = c_ok.settings
    res_pend = c_pend.verify_meta_configuration()
    assert res_pend["ready"] is False
    assert res_pend["template_verified"] is False
    assert any("PENDING" in b for b in res_pend["blockers"])
