"""Mandatory Privacy, Bulk-Pull Collector, and Multi-Format Report Tests."""

import io
import json
import logging
import zipfile

import httpx
from sqlalchemy import select

from app.collectors.cisa_kev import CISAKEVCollector
from app.collectors.debian_ubuntu import DebianSecurityCollector, UbuntuSecurityCollector
from app.collectors.epss import EPSSCollector
from app.collectors.manager import ensure_sources_seeded, run_all_collectors
from app.collectors.msrc import MSRCCollector
from app.collectors.nvd import NVDCollector
from app.collectors.osv import OSVCollector
from app.collectors.redhat_ghsa import GitHubAdvisoryCollector, RedHatCollector
from app.core.logging_config import RedactingFilter
from app.matching.engine import run_matching_engine
from app.models.matching import TechnologyCVEMatch
from app.notifications.whatsapp import WhatsAppCloudClient
from app.risk.engine import run_risk_prioritization
from app.services.inventory_importer import import_inventory_bytes


def test_privacy_zero_inventory_leakage_across_all_collectors(db_session):
    """Confirm package names, versions, hostnames, and IPs NEVER leave in external requests."""
    secret_pkg = "secret-internal-payment-pkg"
    secret_ver = "99.88.77-internal1"
    secret_host = "vault-prod-internal-01.corp"
    secret_ip = "10.240.19.88"

    host_json = json.dumps({
        "hostname": secret_host,
        "operating_system": {"distribution_name": "Ubuntu", "distribution_version": "22.04"},
        "packages": [{"name": secret_pkg, "version": secret_ver, "architecture": "amd64"}],
    }).encode("utf-8")
    import_inventory_bytes(db_session, host_json, f"{secret_ip}.json")
    ensure_sources_seeded(db_session)
    db_session.commit()

    captured_requests = []

    # Build a valid OSV ZIP fixture containing a synthetic CVE for secret_pkg
    osv_zip_buf = io.BytesIO()
    with zipfile.ZipFile(osv_zip_buf, "w") as zf:
        zf.writestr(
            "UBUNTU-CVE-2099-0050.json",
            json.dumps({
                "id": "UBUNTU-CVE-2099-0050",
                "aliases": ["CVE-TEST-2099-0050"],
                "summary": "Synthetic OSV bulk test",
                "affected": [
                    {
                        "package": {"name": secret_pkg, "ecosystem": "Ubuntu:22.04"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "99.99.0"}]}],
                    }
                ],
            }),
        )

    def mock_transport_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append({
            "method": request.method,
            "url": str(request.url),
            "body": request.content.decode("utf-8", errors="replace"),
            "headers": dict(request.headers),
        })
        u = str(request.url)
        if "osv-vulnerabilities" in u:
            return httpx.Response(200, content=osv_zip_buf.getvalue())
        if "epss" in u:
            return httpx.Response(200, json={"data": [{"cve": "CVE-TEST-2099-0050", "epss": "0.75", "percentile": "0.95"}]})
        if "msrc.microsoft.com/cvrf/v3.0/updates" in u:
            return httpx.Response(200, json={"value": []})
        if "ubuntu.com" in u:
            return httpx.Response(200, json={"cves": []})
        if "security-tracker.debian.org" in u:
            return httpx.Response(200, json={})
        if "nvd.nist.gov" in u:
            return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
        if "cisa.gov" in u:
            return httpx.Response(200, json={"catalogVersion": "1", "vulnerabilities": []})
        return httpx.Response(200, json=[])

    http_client = httpx.Client(transport=httpx.MockTransport(mock_transport_handler))
    collectors = [
        CISAKEVCollector(client=http_client),
        NVDCollector(client=http_client),
        UbuntuSecurityCollector(client=http_client),
        OSVCollector(client=http_client),
        DebianSecurityCollector(client=http_client),
        RedHatCollector(client=http_client),
        GitHubAdvisoryCollector(client=http_client),
        MSRCCollector(client=http_client),
        EPSSCollector(client=http_client),
    ]

    run_all_collectors(db_session, collectors_override=collectors, force=True)
    db_session.commit()

    # Assert ZERO outbound requests contain any private package, version, hostname, or IP
    assert len(captured_requests) >= 9
    for req in captured_requests:
        blob = f"{req['url']} {req['body']} {req['headers']}"
        assert secret_pkg not in blob
        assert secret_ver not in blob
        assert secret_host not in blob
        assert secret_ip not in blob

    # Confirm local matching still succeeds on the locally downloaded public bulk feed
    run_matching_engine(db_session)
    run_risk_prioritization(db_session)
    db_session.commit()
    m = db_session.scalar(select(TechnologyCVEMatch))
    assert m is not None
    assert m.evidence_json["cve_id"] == "CVE-TEST-2099-0050"
    assert m.match_classification == "CONFIRMED_AFFECTED"


def test_log_redaction_and_mock_whatsapp_no_network(monkeypatch):
    # 1. Verify log redaction filter scrubs Bearer tokens, apiKey, and passwords
    filt = RedactingFilter()
    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Authorization Bearer supersecret123 apiKey=mykey999 password=topsecret",
        args=(),
        exc_info=None,
    )
    filt.filter(rec)
    assert "supersecret123" not in rec.msg
    assert "mykey999" not in rec.msg
    assert "topsecret" not in rec.msg

    # 2. Verify mock WhatsApp sends zero HTTP requests
    def fail_if_called(request: httpx.Request) -> httpx.Response:
        raise AssertionError("Mock WhatsApp mode must NEVER make outbound HTTP requests!")

    client = WhatsAppCloudClient(http_client=httpx.Client(transport=httpx.MockTransport(fail_if_called)))
    client.settings.WHATSAPP_MODE = "mock"
    res = client.send_text_alert("+15551234567", "Simulated message")
    assert res.success is True
    assert res.mode == "mock"


def test_pdf_excel_and_csv_report_generation(client, auth_headers, db_session):
    import_inventory_bytes(db_session, b"openssl\n", "inv.txt")
    db_session.commit()

    for fmt, prefix in (("csv", b"# Report:"), ("xlsx", b"PK"), ("pdf", b"%PDF")):
        r = client.get(f"/api/v1/reports/download?report_type=full_inventory&fmt={fmt}", headers=auth_headers["auditor"])
        assert r.status_code == 200
        assert r.content.startswith(prefix)

