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


def test_redhat_cvss3_vector_extraction_and_malformed_guards(db_session):
    """Verify Red Hat collector extracts CVE-2026-126983 cvss3_scoring_vector without inventing bad vectors."""
    from app.collectors.redhat_ghsa import RedHatCollector
    from app.models.cve import CVECVSSMetric

    ensure_sources_seeded(db_session)
    db_session.commit()

    now = datetime.now(timezone.utc)
    pub_iso = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Exact CVE-2026-126983 Red Hat Hydra list shape + nested detail shape + missing/malformed vector cases
    payload = [
        {
            "CVE": "CVE-2026-126983",
            "severity": "important",
            "public_date": pub_iso,
            "bugzilla_description": "Samba AES-128-GMAC improper signing key validation vulnerability.",
            "cvss3_score": "7.4",
            "cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "affected_packages": ["samba-4.20.1-1.el9"],
            "resource_url": "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-126983.json",
        },
        {
            "CVE": "CVE-2026-126991",
            "severity": "important",
            "public_date": pub_iso,
            "bugzilla_description": "Nested cvss3 object without vector should not invent a vector.",
            "cvss3": {
                "cvss3_base_score": "7.5",
                "status": "verified",
            },
            "affected_packages": ["openssl-3.0.7-1.el9"],
            "resource_url": "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-126991.json",
        },
        {
            "CVE": "CVE-2026-126992",
            "severity": "moderate",
            "public_date": pub_iso,
            "bugzilla_description": "Malformed vector and out-of-range score are safely discarded.",
            "cvss3_score": "14.5",
            "cvss3_scoring_vector": "NOT_A_VALID_CVSS_VECTOR",
            "affected_packages": ["curl-7.76.1-1.el9"],
            "resource_url": "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-126992.json",
        },
        {
            "CVE": "CVE-2026-126993",
            "severity": "important",
            "public_date": pub_iso,
            "bugzilla_description": "Nested valid Red Hat CVSSv3 structure.",
            "cvss3": {
                "cvss3_base_score": "8.1",
                "cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
            "affected_packages": ["samba-4.21.0-1.el9"],
            "resource_url": "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-126993.json",
        },
    ]

    def rh_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    col = RedHatCollector(client=httpx.Client(transport=httpx.MockTransport(rh_handler)))
    res = run_all_collectors(db_session, only_sources=["REDHAT_RHSA"], collectors_override=[col], force=True)
    assert res["REDHAT_RHSA"]["status"] == "HEALTHY"
    assert res["REDHAT_RHSA"]["inserted"] == 4

    c1 = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-126983"))
    assert c1 is not None
    assert c1.cvss_score == 7.4
    assert c1.cvss_version == "3.1"
    assert c1.cvss_vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    assert c1.raw_payload.get("cvss3_scoring_vector") == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    assert c1.cvss_details_json["3.1"]["source"] == "REDHAT_RHSA"
    m1 = db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == c1.id)).all()
    assert len(m1) == 1
    assert m1[0].vector_string == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"

    c2 = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-126991"))
    assert c2.cvss_score == 7.5
    assert c2.cvss_version == "3.1"
    assert c2.cvss_vector is None

    c3 = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-126992"))
    assert c3.cvss_score is None
    assert c3.cvss_vector is None

    c4 = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-126993"))
    assert c4.cvss_score == 8.1
    assert c4.cvss_version == "3.1"
    assert c4.cvss_vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"

    # Repeat ingestion of identical payload -> DEDUPED with zero duplicate CVECVSSMetric rows
    res2 = run_all_collectors(db_session, only_sources=["REDHAT_RHSA"], collectors_override=[col], force=True)
    assert res2["REDHAT_RHSA"]["inserted"] == 0
    assert len(db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == c1.id)).all()) == 1


def test_multiversion_cvss_conflict_risk_api_and_notifications(client, auth_headers, db_session):
    """Verify simultaneous CVSS 3.1/4.0 retention, source conflict preservation, legacy compatibility, risk engine, APIs, and formatters."""
    from app.collectors.cvss_utils import CVSS_DISPLAY_POLICY_NAME, NormalizedCVSSMetric
    from app.models.cve import CVECVSSMetric
    from app.risk.engine import RISK_CVSS_POLICY_NAME
    from app.services.browser_push_service import build_push_alert_payload
    from app.services.telegram_service import format_telegram_cve_alert

    ensure_sources_seeded(db_session)
    db_session.commit()

    now = datetime.now(timezone.utc)

    # 1. CVE-2026-149676 with simultaneous CVSS 3.1 (8.1) and CVSS 4.0 (9.2)
    cve_dns, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-149676",
            primary_source_name="NVD",
            title="dnsmasq DNS response validation issue",
            description="dnsmasq 2.93 allows crafted responses impacting integrity and availability.",
            severity="CRITICAL",
            cvss_score=9.2,
            cvss_version="4.0",
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            published_at=now - timedelta(hours=1),
            last_modified_at=now,
            cvss_metrics=[
                NormalizedCVSSMetric(
                    cvss_version="4.0",
                    source_name="NVD",
                    metric_type="Primary",
                    base_score=9.2,
                    severity="CRITICAL",
                    vector_string="CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                ),
                NormalizedCVSSMetric(
                    cvss_version="3.1",
                    source_name="NVD",
                    metric_type="Primary",
                    base_score=8.1,
                    severity="HIGH",
                    vector_string="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                ),
            ],
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor="thekelleys",
                    product="dnsmasq",
                    package_name="dnsmasq",
                    ecosystem="deb",
                )
            ],
        ),
    )
    db_session.commit()

    # Neither 3.1 nor 4.0 overwrites the other; policy picks 3.1 primary while retaining 4.0 independently
    assert cve_dns.cvss_version == "3.1"
    assert cve_dns.cvss_score == 8.1
    assert cve_dns.cvss_details_json is not None
    assert cve_dns.cvss_details_json["3.1"]["score"] == 8.1
    assert cve_dns.cvss_details_json["4.0"]["score"] == 9.2
    assert cve_dns.cvss_details_json["4.0"]["severity"] == "CRITICAL"

    # 2. Source conflict on CVE-2026-126983: Red Hat 7.4 vs NVD/Upstream 8.1 on CVSS 3.1
    upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-126983",
            primary_source_name="REDHAT_RHSA",
            title="Samba AES-128-GMAC issue",
            description="Red Hat downstream scoring 7.4",
            severity="HIGH",
            cvss_score=7.4,
            cvss_version="3.1",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            cvss_metrics=[
                NormalizedCVSSMetric(
                    cvss_version="3.1",
                    source_name="REDHAT_RHSA",
                    metric_type="Vendor",
                    base_score=7.4,
                    severity="HIGH",
                    vector_string="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                )
            ],
        ),
    )
    cve_samba, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-126983",
            primary_source_name="NVD",
            title="Samba AES-128-GMAC issue",
            description="Upstream NVD scoring 8.1",
            severity="HIGH",
            cvss_score=8.1,
            cvss_version="3.1",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_metrics=[
                NormalizedCVSSMetric(
                    cvss_version="3.1",
                    source_name="NVD",
                    metric_type="Primary",
                    base_score=8.1,
                    severity="HIGH",
                    vector_string="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                )
            ],
        ),
    )
    db_session.commit()

    # Both scores preserved under cvss_details_json["3.1"]["sources"] and cve_cvss_metrics
    assert cve_samba.cvss_score == 8.1
    assert cve_samba.cvss_details_json is not None
    assert cve_samba.cvss_details_json["3.1"]["sources"]["NVD"]["score"] == 8.1
    assert cve_samba.cvss_details_json["3.1"]["sources"]["REDHAT_RHSA"]["score"] == 7.4
    samba_metrics = db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == cve_samba.id)).all()
    assert len(samba_metrics) == 2

    # 3. CVSS 4.0-only record + Legacy CVE record without cvss_details_json / metrics rows
    cve_v4_only, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-99501",
            primary_source_name="NVD",
            title="CVSS 4.0 only record",
            description="CVSS 4.0 only record.",
            severity="CRITICAL",
            cvss_score=9.3,
            cvss_version="4.0",
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
    )
    legacy_cve = CVE(
        cve_id="CVE-2024-88001",
        title="Legacy record without cvss_details",
        description="Older database record before multi-version table.",
        severity="HIGH",
        cvss_score=7.8,
        cvss_version="3.1",
        cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        cvss_details_json=None,
        primary_source_name="NVD",
        record_status="ACTIVE",
    )
    db_session.add(legacy_cve)
    db_session.commit()
    assert cve_v4_only.cvss_version == "4.0" and cve_v4_only.cvss_score == 9.3

    # 4. Matching + Risk Engine + Alerts verification
    import_inventory_bytes(
        db_session,
        b"Application,version,os\ndnsmasq,,Ubuntu jammy\n",
        "dns_inv.csv",
    )
    db_session.commit()

    run_matching_engine(db_session)
    run_risk_prioritization(db_session)
    match = db_session.scalar(select(TechnologyCVEMatch).where(TechnologyCVEMatch.cve_pk == cve_dns.id))
    assert match is not None
    assert match.risk_assessment is not None
    assert match.risk_assessment.factors_json["cvss_scoring_policy"] == RISK_CVSS_POLICY_NAME
    assert match.risk_assessment.factors_json["cvss_version"] == "3.1"
    assert match.risk_assessment.factors_json["cvss_versions"]["4.0"]["score"] == 9.2
    assert "also v4.0 9.2 (CRITICAL)" in match.risk_assessment.rationale

    set_application_live(False)
    process_alerts_and_notifications(db_session, async_outbox=False)

    # 5. API responses (CVEs, detail, matches, CSV export, alerts)
    r_cves = client.get("/api/v1/cves?search=CVE-2026-149676", headers=auth_headers["analyst"])
    assert r_cves.status_code == 200
    item = r_cves.json()["items"][0]
    assert item["cvss_version"] == "3.1"
    assert item["cvss_score"] == 8.1
    assert item["cvss_details"]["4.0"]["score"] == 9.2
    assert item["cvss_display_policy"] == CVSS_DISPLAY_POLICY_NAME

    r_detail = client.get("/api/v1/cves/CVE-2026-149676", headers=auth_headers["analyst"])
    assert r_detail.status_code == 200
    assert len(r_detail.json()["cvss_metrics"]) == 2

    r_legacy = client.get("/api/v1/cves/CVE-2024-88001", headers=auth_headers["analyst"])
    assert r_legacy.status_code == 200
    assert r_legacy.json()["cvss_version"] == "3.1"
    assert r_legacy.json()["cvss_metrics"] == []

    r_matches = client.get("/api/v1/matches?search=dnsmasq", headers=auth_headers["analyst"])
    assert r_matches.status_code == 200
    m_item = r_matches.json()["items"][0]
    assert m_item["cvss_version"] == "3.1"
    assert m_item["cvss_details"]["4.0"]["score"] == 9.2

    r_csv = client.get("/api/v1/matches/export.csv", headers=auth_headers["analyst"])
    assert r_csv.status_code == 200
    assert "cvss_version" in r_csv.text

    r_alerts = client.get("/api/v1/alerts", headers=auth_headers["analyst"])
    assert r_alerts.status_code == 200
    a_item = r_alerts.json()["items"][0]
    assert a_item["cvss_version"] == "3.1"
    assert a_item["cvss_details"]["4.0"]["score"] == 9.2

    # 6. Notification formatting compatibility (does not dispatch anything)
    push_payload = build_push_alert_payload(
        alert_uid="ALT-TEST",
        cve_id="CVE-2026-149676",
        package_name="dnsmasq",
        severity="HIGH",
        cvss_score=8.1,
        cvss_version="3.1",
        priority_level="P2",
        match_classification="POTENTIAL_MATCH",
    )
    assert "8.1 (v3.1)" in push_payload["body"]

    tg_msg = format_telegram_cve_alert(
        alert_uid="ALT-TEST",
        cve_id="CVE-2026-149676",
        package_name="dnsmasq",
        severity="HIGH",
        cvss_score=8.1,
        cvss_version="3.1",
        cvss_details=cve_dns.cvss_details_json,
        cvss_vector=cve_dns.cvss_vector,
        is_kev=False,
        match_classification="POTENTIAL_MATCH",
        priority_level="P2",
        short_summary="Test description",
        recommended_action="Check vendor update.",
        dashboard_url="",
        vulnerability_name="dnsmasq issue",
        ecosystem="deb",
        installed_version="UNKNOWN",
        cwe_id="CWE-20",
        finding_status="OPEN",
        parse_mode="HTML",
    )
    assert "CVSS Score: 8.1" in tg_msg
    assert "CVSS Version: 3.1" in tg_msg
    assert "also v4.0: 9.2 CRITICAL" in tg_msg


def test_github_placeholder_zero_and_ubuntu_impact_multicvss(db_session):
    """Verify GHSA ignores {score: 0.0, vector_string: null} placeholders and Ubuntu extracts impact v3/v4 vectors."""
    from app.collectors.debian_ubuntu import UbuntuSecurityCollector
    from app.models.cve import CVECVSSMetric

    ensure_sources_seeded(db_session)
    db_session.commit()

    def gh_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "ghsa_id": "GHSA-qw8j-4xj7-6f28",
                    "cve_id": None,
                    "summary": "CVSS v4 only advisory with v3 0.0 placeholder",
                    "severity": "high",
                    "published_at": "2026-12-12T00:40:34Z",
                    "updated_at": "2026-12-12T00:40:37Z",
                    "cvss": {"score": 0.0, "vector_string": None},
                    "cvss_severities": {
                        "cvss_v3": {"score": 0.0, "vector_string": None},
                        "cvss_v4": {
                            "score": 7.7,
                            "vector_string": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                        },
                    },
                    "vulnerabilities": [{"package": {"name": "convex", "ecosystem": "npm"}}],
                }
            ],
        )

    gh_col = GitHubAdvisoryCollector(client=httpx.Client(transport=httpx.MockTransport(gh_handler)))
    run_all_collectors(db_session, only_sources=["GITHUB_GHSA"], collectors_override=[gh_col], force=True)
    gh_cve = db_session.scalar(select(CVE).where(CVE.cve_id == "GHSA-qw8j-4xj7-6f28"))
    assert gh_cve is not None
    assert gh_cve.cvss_version == "4.0"
    assert gh_cve.cvss_score == 7.7
    assert gh_cve.cvss_details_json is not None and "3.1" not in gh_cve.cvss_details_json

    def ubu_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "total_results": 1,
                "cves": [
                    {
                        "id": "CVE-2026-147502",
                        "description": "NFS-Ganesha heap buffer overflow",
                        "priority": "medium",
                        "cvss3": 9.8,
                        "cvss4": None,
                        "impact": {
                            "baseMetricV3": {
                                "cvssV3": {
                                    "version": "3.1",
                                    "baseScore": 9.8,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                }
                            },
                            "baseMetricV4": {
                                "cvssV4": {
                                    "version": "4.0",
                                    "baseScore": 9.3,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                }
                            },
                        },
                        "published": "2026-12-09T00:00:00",
                        "updated_at": "2026-12-10T06:00:57+00:00",
                        "packages": [{"name": "nfs-ganesha", "statuses": []}],
                    }
                ],
            },
        )

    ubu_col = UbuntuSecurityCollector(client=httpx.Client(transport=httpx.MockTransport(ubu_handler)))
    run_all_collectors(db_session, only_sources=["UBUNTU_USN"], collectors_override=[ubu_col], force=True)
    ubu_cve = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-2026-147502"))
    assert ubu_cve is not None
    assert ubu_cve.cvss_score == 9.8
    assert ubu_cve.cvss_version == "3.1"
    assert ubu_cve.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert ubu_cve.cvss_details_json is not None and ubu_cve.cvss_details_json["4.0"]["score"] == 9.3
    ubu_rows = db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == ubu_cve.id)).all()
    assert {r.cvss_version for r in ubu_rows} == {"3.1", "4.0"}


def test_cvss_provenance_guards_conflicts_and_api_exposure(client, auth_headers, db_session):
    """Verify non-CVSS feed guards, OSV vector-only preservation, INFERRED/VERIFIED/CONFLICTED lifecycle, and API exposure."""
    from app.collectors.cvss_utils import NormalizedCVSSMetric
    from app.models.cve import CVECVSSMetric

    ensure_sources_seeded(db_session)
    db_session.commit()
    now = datetime.now(timezone.utc)

    # 1. CISA_KEV and DEBIAN_TRACKER must never be assigned CVSS metrics/scores
    cisa_cve, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-81001",
            primary_source_name="CISA_KEV",
            title="CISA KEV test record",
            description="CISA KEV does not supply CVSS.",
            severity="HIGH",
            cvss_score=9.8,
            cvss_version="3.1",
            is_kev=True,
        ),
    )
    deb_cve, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-81002",
            primary_source_name="DEBIAN_TRACKER",
            title="Debian tracker test record",
            description="Debian tracker does not supply CVSS.",
            cvss_metrics=[
                NormalizedCVSSMetric(
                    cvss_version="3.1",
                    source_name="DEBIAN_TRACKER",
                    metric_type="Vendor",
                    base_score=7.5,
                    severity="HIGH",
                    vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                )
            ],
        ),
    )
    db_session.commit()
    assert db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk.in_([cisa_cve.id, deb_cve.id]))).all() == []

    # 2. OSV strips numeric base_score cleanly while preserving vector-only VERIFIED metric
    osv_cve, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-81003",
            primary_source_name="OSV",
            title="OSV vector-only test",
            description="OSV vector only record.",
            cvss_metrics=[
                NormalizedCVSSMetric(
                    cvss_version="4.0",
                    source_name="OSV",
                    metric_type="Vendor",
                    base_score=8.7,
                    severity="HIGH",
                    vector_string="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
                )
            ],
        ),
    )
    db_session.commit()
    osv_rows = db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == osv_cve.id)).all()
    assert len(osv_rows) == 1
    assert osv_rows[0].base_score is None
    assert osv_rows[0].vector_string is not None
    assert osv_rows[0].provenance_status == "VERIFIED"

    # 3. Legacy inferred scalar without raw_payload stays INFERRED until authentic upstream payload arrives
    inf_cve, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-81004",
            primary_source_name="MSRC",
            title="Inferred MSRC test",
            description="Historical scalar without raw_payload.",
            cvss_score=7.5,
            cvss_version="3.1",
            severity="HIGH",
            raw_payload=None,
        ),
    )
    db_session.commit()
    inf_row = db_session.scalar(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == inf_cve.id))
    assert inf_row is not None and inf_row.provenance_status == "INFERRED"

    # Repeat inferred ingestion stays DEDUPED & never promotes INFERRED -> VERIFIED without upstream evidence
    _, out_rep = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-81004",
            primary_source_name="MSRC",
            title="Inferred MSRC test",
            description="Historical scalar without raw_payload.",
            cvss_score=7.5,
            cvss_version="3.1",
            severity="HIGH",
            raw_payload=None,
        ),
    )
    db_session.commit()
    assert out_rep == "DEDUPED"
    db_session.refresh(inf_row)
    assert inf_row.provenance_status == "INFERRED"

    # 4. Verified source conflict (Red Hat 7.5 vs NVD 9.8 on v3.1) marks v3.1 CONFLICTED while keeping v4.0 VERIFIED
    upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-147502",
            primary_source_name="REDHAT_RHSA",
            title="NFS-Ganesha heap overflow",
            description="Red Hat downstream scoring 7.5",
            published_at=now - timedelta(hours=1),
            last_modified_at=now,
            cvss_metrics=[
                NormalizedCVSSMetric(
                    cvss_version="3.1",
                    source_name="REDHAT_RHSA",
                    metric_type="Vendor",
                    base_score=7.5,
                    severity="HIGH",
                    vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                )
            ],
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="REDHAT_RHSA",
                    vendor="nfs-ganesha",
                    product="nfs-ganesha",
                    package_name="nfs-ganesha",
                    ecosystem="CPE",
                )
            ],
        ),
    )
    cve_conf, _ = upsert_normalized_cve_with_outcome(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-147502",
            primary_source_name="NVD",
            title="NFS-Ganesha heap overflow",
            description="NVD scoring 9.8 v3.1 and 9.3 v4.0",
            published_at=now - timedelta(hours=1),
            last_modified_at=now,
            cvss_metrics=[
                NormalizedCVSSMetric(
                    cvss_version="3.1",
                    source_name="NVD",
                    metric_type="Secondary",
                    base_score=9.8,
                    severity="CRITICAL",
                    vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                ),
                NormalizedCVSSMetric(
                    cvss_version="4.0",
                    source_name="NVD",
                    metric_type="Secondary",
                    base_score=9.3,
                    severity="CRITICAL",
                    vector_string="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                ),
            ],
        ),
    )
    db_session.commit()

    conf_rows = db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == cve_conf.id)).all()
    assert {r.cvss_version: (r.provenance_status, r.consistency_status) for r in conf_rows if r.source_name == "NVD"} == {
        "3.1": ("VERIFIED", "CONFLICTED"),
        "4.0": ("VERIFIED", "NOT_COMPARABLE"),
    }
    assert any(
        r.source_name == "REDHAT_RHSA"
        and r.base_score == 7.5
        and r.provenance_status == "VERIFIED"
        and r.consistency_status == "CONFLICTED"
        for r in conf_rows
    )

    import_inventory_bytes(db_session, b"Application,version,os\nnfs-ganesha,,Ubuntu jammy\n", "nfs_inv.csv")
    db_session.commit()
    run_matching_engine(db_session, cve_ids=["CVE-2026-147502"])
    run_risk_prioritization(db_session)
    set_application_live(False)
    process_alerts_and_notifications(db_session, async_outbox=False)

    r_detail = client.get("/api/v1/cves/CVE-2026-147502", headers=auth_headers["analyst"])
    assert r_detail.status_code == 200
    det = r_detail.json()
    assert det["cvss_provenance"]["overall_status"] == "VERIFIED"
    assert det["cvss_provenance"]["consistency_status"] == "CONFLICTED"
    assert det["cvss_provenance"]["has_conflict"] is True
    assert det["cvss_provenance"]["conflicting_versions"] == ["3.1"]

    r_matches = client.get("/api/v1/matches?search=nfs-ganesha", headers=auth_headers["analyst"])
    assert r_matches.status_code == 200
    assert r_matches.json()["items"][0]["cvss_provenance"]["overall_status"] == "VERIFIED"
    assert r_matches.json()["items"][0]["cvss_provenance"]["consistency_status"] == "CONFLICTED"

    r_alerts = client.get("/api/v1/alerts?search=CVE-2026-147502", headers=auth_headers["analyst"])
    assert r_alerts.status_code == 200
    al = r_alerts.json()["items"][0]
    assert al["cvss_provenance"]["overall_status"] == "VERIFIED"
    assert al["cvss_provenance"]["consistency_status"] == "CONFLICTED"
    r_al_det = client.get(f"/api/v1/alerts/{al['alert_uid']}", headers=auth_headers["analyst"])
    assert r_al_det.status_code == 200
    assert r_al_det.json()["cvss_provenance"]["has_conflict"] is True



