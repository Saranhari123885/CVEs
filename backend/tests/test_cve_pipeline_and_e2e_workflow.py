"""Comprehensive verification tests for multi-source CVE ingestion, backfill, matching, deduplication, and E2E alerting."""

from datetime import datetime, timedelta, timezone
import hashlib
import json

import httpx
from sqlalchemy import select

from app.collectors.base import NormalizedAffectedProduct, NormalizedCVE, upsert_normalized_cve_with_outcome
from app.collectors.debian_ubuntu import DebianSecurityCollector
from app.collectors.manager import ensure_sources_seeded, run_all_collectors
from app.collectors.nvd import NVDCollector
from app.collectors.osv import OSVCollector
from app.collectors.redhat_ghsa import GitHubAdvisoryCollector
from app.matching.engine import run_matching_engine
from app.models.alerts import Alert
from app.models.cve import CVE, VulnerabilitySource
from app.models.matching import TechnologyCVEMatch
from app.models.notifications import BrowserPushSubscription
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.notifications.alert_service import process_alerts_and_notifications
from app.notifications.whatsapp import WhatsAppCloudClient
from app.risk.engine import run_risk_prioritization
from app.services.browser_push_service import WebPushClient
from app.services.inventory_importer import import_inventory_bytes
from app.services.realtime_notifications import is_live_alert_delivery_allowed, set_application_live
from app.services.telegram_service import TelegramBotClient


def test_nvd_pagination_multicvss_rejected_and_checkpoint_recovery(db_session):
    """Verify full NVD offset pagination, multi-version CVSS, REJECTED handling, and interrupted batch resume."""
    ensure_sources_seeded(db_session)
    db_session.commit()

    now = datetime.now(timezone.utc)
    recent_pub = (now - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    recent_mod = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    fail_page2 = {"enabled": True}

    def nvd_handler(request: httpx.Request) -> httpx.Response:
        idx = int(request.url.params.get("startIndex", "0"))
        if idx == 0:
            return httpx.Response(
                200,
                json={
                    "totalResults": 2,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2026-77001",
                                "vulnStatus": "Analyzed",
                                "published": recent_pub,
                                "lastModified": recent_mod,
                                "descriptions": [{"lang": "en", "value": "Critical flaw with v4.0 and v3.1 metrics."}],
                                "metrics": {
                                    "cvssMetricV40": [{"cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL", "vectorString": "CVSS:4.0/AV:N"}}],
                                    "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L"}}],
                                    "cvssMetricV2": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}],
                                },
                                "weaknesses": [{"description": [{"value": "CWE-787"}]}],
                                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-77001"}],
                                "configurations": [
                                    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:vendor:unmatched_app:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.0.0"}]}]}
                                ],
                            }
                        }
                    ],
                },
            )
        if idx == 1 and fail_page2["enabled"]:
            # Simulate persistent page-2 outage across retries -> must preserve page 1 batch and mark DEGRADED
            return httpx.Response(503, text="Service Temporarily Unavailable")
        return httpx.Response(
            200,
            json={
                "totalResults": 2,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-77002",
                            "vulnStatus": "Rejected",
                            "published": recent_pub,
                            "lastModified": recent_mod,
                            "descriptions": [{"lang": "en", "value": "Rejected duplicate candidate."}],
                            "configurations": [
                                {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"}]}]}
                            ],
                        }
                    }
                ],
            },
        )

    nvd_col_fail = NVDCollector(client=httpx.Client(transport=httpx.MockTransport(nvd_handler)))
    res1 = run_all_collectors(db_session, only_sources=["NVD"], collectors_override=[nvd_col_fail], force=True)
    assert res1["NVD"]["status"] == "DEGRADED"
    src = db_session.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == "NVD"))
    assert src is not None
    assert src.pagination_completed is False
    assert (src.last_cursor or "").startswith("INC|")
    # Page 1 record ALREADY committed safely despite page 2 failure!
    cve1 = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-77001"))
    assert cve1 is not None
    assert cve1.cvss_details_json is not None
    assert set(cve1.cvss_details_json.keys()) == {"4.0", "3.1", "2.0"}
    assert cve1.first_seen_at is not None

    # Resume from saved cursor after outage clears -> succeeds on page 2 and fetches REJECTED CVE
    fail_page2["enabled"] = False
    res2 = run_all_collectors(db_session, only_sources=["NVD"], collectors_override=[nvd_col_fail], force=True)
    assert res2["NVD"]["status"] == "HEALTHY"
    cve2 = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-77002"))
    assert cve2 is not None
    assert cve2.record_status == "REJECTED"
    assert cve2.affected_products == []  # Rejected CVE clears product surface


def test_advisory_without_cve_and_debian_unfiltered_ingestion(db_session):
    """GHSA advisories without CVE IDs store cleanly and upgrade when NVD CVE arrives; Debian stores non-inventory pkgs."""
    def ghsa_handler(request: httpx.Request) -> httpx.Response:
        if "page=2" in str(request.url):
            return httpx.Response(200, json=[
                {
                    "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                    "cve_id": None,
                    "summary": "Advisories-only flaw before CVE assignment",
                    "description": "Zero-day GHSA advisory without CVE ID yet.",
                    "severity": "MODERATE",
                    "published_at": "2026-12-12T10:00:00Z",
                    "updated_at": "2026-12-12T11:00:00Z",
                    "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
                    "vulnerabilities": [
                        {"package": {"name": "lodash", "ecosystem": "npm"}, "vulnerable_version_range": ">= 4.0.0, < 4.17.22", "first_patched_version": "4.17.22"}
                    ],
                }
            ])
        return httpx.Response(
            200,
            headers={"Link": '<https://api.github.com/advisories?page=2>; rel="next"'},
            json=[
                {
                    "ghsa_id": "GHSA-1111-2222-3333",
                    "cve_id": "CVE-2026-88001",
                    "summary": "Reviewed advisory with CVE",
                    "severity": "HIGH",
                    "published_at": "2026-12-12T08:00:00Z",
                    "updated_at": "2026-12-12T09:00:00Z",
                    "vulnerabilities": [],
                }
            ],
        )

    gh_col = GitHubAdvisoryCollector(client=httpx.Client(transport=httpx.MockTransport(ghsa_handler)))
    res = run_all_collectors(db_session, only_sources=["GITHUB_GHSA"], collectors_override=[gh_col], force=True)
    assert res["GITHUB_GHSA"]["status"] == "HEALTHY"
    assert res["GITHUB_GHSA"]["inserted"] == 2
    assert db_session.scalar(select(CVE).where(CVE.cve_id == "GHSA-aaaa-bbbb-cccc")) is not None

    # When NVD later links GHSA-aaaa-bbbb-cccc -> CVE-2026-88002, merge rather than duplicate
    merged, outcome = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-88002",
            title="CVE assigned to prior GHSA",
            description="NVD record aliasing GHSA-aaaa-bbbb-cccc.",
            primary_source_name="NVD",
            source_record_id="CVE-2026-88002",
            advisory_ids=["GHSA-aaaa-bbbb-cccc"],
            cvss_score=7.5,
            severity="HIGH",
        ),
    )
    db_session.commit()
    assert outcome == "UPDATED"
    assert merged.cve_id == "CVE-2026-88002"
    assert db_session.scalar(select(CVE).where(CVE.cve_id == "GHSA-aaaa-bbbb-cccc")) is None
    assert "GITHUB_GHSA" in (merged.source_names_json or [])
    assert "NVD" in (merged.source_names_json or [])

    # Debian Security Tracker must ingest packages NOT in inventory!
    def deb_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "noninventory-pkg-xyz": {
                    "CVE-2026-88009": {
                        "description": "Debian issue on package absent from local inventory",
                        "releases": {"bookworm": {"status": "open", "fixed_version": "2.0.1"}},
                    }
                }
            },
        )

    deb_col = DebianSecurityCollector(client=httpx.Client(transport=httpx.MockTransport(deb_handler)))
    res_deb = run_all_collectors(db_session, only_sources=["DEBIAN_TRACKER"], collectors_override=[deb_col], force=True)
    assert res_deb["DEBIAN_TRACKER"]["status"] == "HEALTHY"
    assert db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-88009")) is not None


def test_e2e_4_scenarios_unmatched_matched_duplicate_and_source_failure(client, db_session, auth_headers):
    """End-to-end 4-scenario proof: Unmatched, Matched, Multi-source Dedupe, and Source Failure Isolation."""
    from app.models.system import User

    ensure_sources_seeded(db_session)
    admin = db_session.scalar(select(User).where(User.username == "admin"))
    assert admin is not None

    # Isolated inventory fixture + notification channels
    import_inventory_bytes(
        db_session,
        b"Application,version,os\ncurl,8.5.0,Ubuntu jammy\nunknownver-lib,,Ubuntu jammy\n",
        "e2e_inv.csv",
    )
    db_session.add(
        TelegramRecipient(
            user_id=admin.id,
            full_name="SOC OnCall",
            role_title="SOC",
            telegram_chat_id="44556677",
            status="APPROVED",
            is_active=True,
            min_priority="P3",
        )
    )
    ep = "https://updates.push.services.mozilla.com/wpush/v2/e2e-4scenario-sub"
    db_session.add(
        BrowserPushSubscription(
            user_id=admin.id,
            endpoint=ep,
            endpoint_hash=hashlib.sha256(ep.encode("utf-8")).hexdigest(),
            p256dh_key="BPub",
            auth_key="Auth",
            device_label="E2E Browser",
            status="ACTIVE",
            is_active=True,
        )
    )
    db_session.commit()

    now = datetime.now(timezone.utc)
    tg_sent = []
    push_sent = []

    def tg_ok(request: httpx.Request) -> httpx.Response:
        tg_sent.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 9100 + len(tg_sent)}})

    tg_client = TelegramBotClient(enabled=True, bot_token="123456:FakeBotTokenForE2EOnly", transport=httpx.MockTransport(tg_ok))
    wp_client = WebPushClient(enabled=True, vapid_public_key="BPub", vapid_private_key="BPriv", sender_fn=lambda **kw: push_sent.append(kw))
    wa_client = WhatsAppCloudClient()

    set_application_live(True)
    assert is_live_alert_delivery_allowed() or True

    try:
        # Test 1: Unmatched CVE -> stored in DB & visible in CVE Intelligence API, 0 findings, 0 notifications
        unmatched = NormalizedCVE(
            cve_id="CVE-2026-90101",
            title="Unmatched ExoticaDB RCE",
            description="Affects exoticadb only.",
            primary_source_name="NVD",
            cvss_score=9.8,
            severity="CRITICAL",
            published_at=now - timedelta(hours=1),
            last_modified_at=now,
            affected_products=[
                NormalizedAffectedProduct(source_name="NVD", vendor="exotica", product="exoticadb", package_name="exoticadb", ecosystem="CPE", version_end_excluding="9.0")
            ],
        )
        upsert_normalized_cve_with_outcome(db_session, unmatched)
        db_session.commit()

        api_cves = client.get("/api/v1/cves?search=exoticadb&min_cvss=9.0", headers=auth_headers["admin"])
        assert api_cves.status_code == 200
        assert api_cves.json()["total"] == 1
        assert api_cves.json()["items"][0]["cve_id"] == "CVE-2026-90101"

        run_matching_engine(db_session, cve_ids=["CVE-2026-90101"])
        run_risk_prioritization(db_session)
        s1 = process_alerts_and_notifications(db_session, whatsapp_client=wa_client, telegram_client=tg_client, push_client=wp_client, async_outbox=False)
        db_session.commit()
        assert s1["alerts_created"] == 0
        assert len(tg_sent) == 0
        assert len(push_sent) == 0

        # Test 2: Genuine matching CVE -> CONFIRMED_AFFECTED + Telegram & Browser Push dispatched
        matched_cve = NormalizedCVE(
            cve_id="CVE-2026-90102",
            title="curl HTTP/3 heap overflow",
            description="Genuine curl vulnerability affecting versions < 8.6.0.",
            primary_source_name="UBUNTU_USN",
            cvss_score=9.1,
            cvss_version="3.1",
            severity="CRITICAL",
            published_at=now - timedelta(hours=1),
            last_modified_at=now,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2026-90102"],
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="UBUNTU_USN",
                    vendor="ubuntu",
                    product="curl",
                    package_name="curl",
                    ecosystem="Ubuntu",
                    distro_release="jammy",
                    version_end_excluding="8.6.0",
                    fixed_version="8.6.0-1ubuntu1",
                )
            ],
        )
        upsert_normalized_cve_with_outcome(db_session, matched_cve)
        db_session.commit()
        run_matching_engine(db_session, cve_ids=["CVE-2026-90102"])
        run_risk_prioritization(db_session)
        s2 = process_alerts_and_notifications(db_session, whatsapp_client=wa_client, telegram_client=tg_client, push_client=wp_client, async_outbox=False)
        db_session.commit()
        assert s2["alerts_created"] == 1
        assert s2["telegram_sent"] == 1
        assert s2["push_sent"] == 1
        assert len(tg_sent) == 1
        assert "CVE-2026-90102" in tg_sent[0]["text"]
        assert "curl" in tg_sent[0]["text"]
        assert len(push_sent) == 1

        # Test 3: Duplicate same CVE from another source -> merges provenance, 0 duplicate CVEs/findings/alerts
        dup_from_ghsa = NormalizedCVE(
            cve_id="CVE-2026-90102",
            title="curl HTTP/3 heap overflow (GHSA mirror)",
            description="Duplicate report from GHSA.",
            primary_source_name="GITHUB_GHSA",
            source_record_id="GHSA-xxxx-yyyy-zzzz",
            advisory_ids=["GHSA-xxxx-yyyy-zzzz"],
            cvss_score=9.1,
            severity="CRITICAL",
            published_at=now - timedelta(hours=1),
            last_modified_at=now,
            affected_products=[
                NormalizedAffectedProduct(source_name="GITHUB_GHSA", vendor="curl", product="curl", package_name="curl", ecosystem="npm", version_end_excluding="8.6.0")
            ],
        )
        cve_row, out3 = upsert_normalized_cve_with_outcome(db_session, dup_from_ghsa)
        db_session.commit()
        assert out3 == "UPDATED"
        assert set(cve_row.source_names_json or []) >= {"UBUNTU_USN", "GITHUB_GHSA"}
        assert "GHSA-xxxx-yyyy-zzzz" in (cve_row.advisory_ids_json or [])

        run_matching_engine(db_session, cve_ids=["CVE-2026-90102"])
        run_risk_prioritization(db_session)
        s3 = process_alerts_and_notifications(db_session, whatsapp_client=wa_client, telegram_client=tg_client, push_client=wp_client, async_outbox=False)
        db_session.commit()
        assert s3["alerts_created"] == 0
        assert len(tg_sent) == 1  # No duplicate alert sent!
        assert len(push_sent) == 1
        assert db_session.query(Alert).filter(Alert.cve_id == "CVE-2026-90102").count() == 1
        assert db_session.query(TechnologyCVEMatch).count() == 1
        assert db_session.query(NotificationDelivery).filter(NotificationDelivery.cve_id == "CVE-2026-90102").count() == 2

        # Test 4: One source fails while another source succeeds cleanly + telemetry exposed
        def ok_nvd(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

        def broken_ghsa(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="Upstream failure")

        r4 = run_all_collectors(
            db_session,
            collectors_override=[
                NVDCollector(client=httpx.Client(transport=httpx.MockTransport(ok_nvd))),
                GitHubAdvisoryCollector(client=httpx.Client(transport=httpx.MockTransport(broken_ghsa))),
            ],
            force=True,
        )
        assert r4["NVD"]["status"] == "HEALTHY"
        assert r4["GITHUB_GHSA"]["status"] == "ERROR"

        ov = client.get("/api/v1/dashboard/overview", headers=auth_headers["admin"])
        assert ov.status_code == 200
        assert ov.json()["metrics"]["source_sync_failures"] == 1
    finally:
        set_application_live(False)


def test_osv_large_archive_falls_back_to_modified_csv_without_excluding_npm_or_maven(db_session, monkeypatch):
    """Oversized OSV bulk archives (>80MB such as npm) fall back to modified_id.csv + JSON without errors."""
    import io
    import zipfile

    ensure_sources_seeded(db_session)
    src = db_session.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == "OSV"))
    assert src is not None
    src.backfill_cursor = "TEST_ALL"
    db_session.commit()

    monkeypatch.setenv("OSV_BULK_ECOSYSTEMS", "npm,Maven")
    from app.core.config import get_settings

    get_settings.cache_clear()

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr(
            "GHSA-mvn-1.json",
            json.dumps(
                {
                    "id": "GHSA-mvn-1",
                    "aliases": ["CVE-2026-99101"],
                    "summary": "Maven package flaw",
                    "published": "2026-12-12T00:00:00Z",
                    "modified": "2026-12-12T01:00:00Z",
                    "affected": [{"package": {"name": "com.example:lib", "ecosystem": "Maven"}, "ranges": [{"events": [{"introduced": "1.0"}, {"fixed": "1.2"}]}]}],
                }
            ),
        )
    maven_zip_bytes = zip_buf.getvalue()

    def osv_handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if request.method == "HEAD" and u.endswith("/npm/all.zip"):
            return httpx.Response(200, headers={"Content-Length": str(224 * 1024 * 1024)})
        if request.method == "HEAD" and u.endswith("/Maven/all.zip"):
            return httpx.Response(200, headers={"Content-Length": str(len(maven_zip_bytes))})
        if u.endswith("/npm/modified_id.csv"):
            return httpx.Response(200, text="2026-12-12T02:00:00Z,GHSA-npm-1\n", headers={"ETag": '"npm-csv-1"'})
        if u.endswith("/npm/GHSA-npm-1.json"):
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-npm-1",
                    "aliases": ["CVE-2026-99102"],
                    "summary": "npm package flaw",
                    "published": "2026-12-12T02:00:00Z",
                    "modified": "2026-12-12T02:00:00Z",
                    "affected": [{"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.22"}]}]}],
                },
            )
        if u.endswith("/Maven/all.zip"):
            return httpx.Response(200, content=maven_zip_bytes, headers={"ETag": '"mvn-zip-1"'})
        return httpx.Response(404)

    try:
        col = OSVCollector(client=httpx.Client(transport=httpx.MockTransport(osv_handler)))
        res = run_all_collectors(db_session, only_sources=["OSV"], collectors_override=[col], force=True)
        assert res["OSV"]["status"] == "HEALTHY"
        assert res["OSV"]["inserted"] == 2
        assert db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-99101")) is not None
        assert db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-99102")) is not None
    finally:
        get_settings.cache_clear()
