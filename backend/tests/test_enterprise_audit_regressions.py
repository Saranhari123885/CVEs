"""Regression tests for verified enterprise security audit findings and fixes."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io

from types import SimpleNamespace

import httpx
import openpyxl
import pytest
from sqlalchemy import select

from app.collectors.base import NormalizedAffectedProduct, NormalizedCVE, upsert_normalized_cve
from app.matching.engine import run_matching_engine
from app.matching.version_eval import compare_dpkg_versions
from app.models.alerts import Alert, SecurityRecipient
from app.models.inventory import Technology
from app.models.matching import TechnologyCVEMatch
from app.models.notifications import BrowserPushSubscription, NotificationOutboxEvent
from app.models.system import User
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.notifications.alert_service import process_alerts_and_notifications
from app.notifications.whatsapp import WhatsAppCloudClient
from app.services.audit import record_audit_log
from app.services.browser_push_service import WebPushClient, _SafePushSession, sanitize_push_error, validate_push_endpoint_url
from app.services.inventory_importer import import_inventory_bytes
from app.services.realtime_notifications import (
    is_live_alert_delivery_allowed,
    process_pending_outbox_events,
    recover_stale_outbox_events,
    set_application_live,
    trigger_async_outbox_worker,
)
from app.services.reports import generate_report_bytes, sanitize_spreadsheet_cell
from app.services.telegram_service import TelegramBotClient


def _create_custom_role_user(client, admin_headers, db_session, *, role_name: str, permissions: list, employee_id: str, email: str, password: str):
    r_res = client.post(
        "/api/v1/roles",
        json={"name": role_name, "display_name": role_name, "permissions": permissions},
        headers=admin_headers,
    )
    assert r_res.status_code in (201, 409)
    u_res = client.post(
        "/api/v1/users",
        json={
            "employee_id": employee_id,
            "full_name": role_name,
            "email": email,
            "department": "SecOps",
            "designation": "Tester",
            "role": role_name,
            "password_mode": "TEMP_PASSWORD",
            "initial_password": password,
            "force_password_change": False,
        },
        headers=admin_headers,
    )
    assert u_res.status_code == 201
    login = client.post("/api/v1/auth/login", json={"identifier": email, "password": password})
    assert login.status_code == 200
    tok = login.json()["access_token"]
    client.cookies.clear()
    return u_res.json()["user"]["id"], {"Authorization": f"Bearer {tok}"}


def test_rbac_hierarchy_and_granular_permission_regressions(client, db_session, auth_headers):
    # Create a SECURITY_ADMIN target
    sa_res = client.post(
        "/api/v1/users",
        json={
            "employee_id": "EMP-REG-SA",
            "full_name": "Target SecAdmin",
            "email": "target.sa@company.internal",
            "department": "SecOps",
            "designation": "Security Admin",
            "role": "SECURITY_ADMIN",
            "password_mode": "TEMP_PASSWORD",
            "initial_password": "SecAdminReg#2026!",
            "force_password_change": False,
        },
        headers=auth_headers["admin"],
    )
    assert sa_res.status_code == 201
    sa_id = sa_res.json()["user"]["id"]

    # Custom lower-ranked role (rank 30) granted users.* MUST NOT modify higher-ranked SECURITY_ADMIN (rank 70)
    _, mgr_hdr = _create_custom_role_user(
        client,
        auth_headers["admin"],
        db_session,
        role_name="HR_USER_HELPER",
        permissions=["dashboard.view", "users.view", "users.update", "users.suspend", "users.reset_password"],
        employee_id="EMP-REG-HR",
        email="hr.helper@company.internal",
        password="HrHelperReg#2026!",
    )
    assert client.patch(f"/api/v1/users/{sa_id}", json={"department": "Hijacked"}, headers=mgr_hdr).status_code == 403
    assert client.post(f"/api/v1/users/{sa_id}/suspend", headers=mgr_hdr).status_code == 403
    assert client.post(f"/api/v1/users/{sa_id}/reset-password", json={"mode": "TEMP_PASSWORD"}, headers=mgr_hdr).status_code == 403

    # Custom role with users.update WITHOUT users.reset_password CANNOT toggle must_change_password
    target_id, upd_only_hdr = _create_custom_role_user(
        client,
        auth_headers["admin"],
        db_session,
        role_name="USER_PROFILE_EDITOR",
        permissions=["dashboard.view", "users.view", "users.update"],
        employee_id="EMP-REG-UPD",
        email="upd.only@company.internal",
        password="UpdOnlyReg#2026!",
    )
    assert client.patch(f"/api/v1/users/{target_id}", json={"must_change_password": True}, headers=upd_only_hdr).status_code == 403
    # Without audit.view, user detail hides audit_history
    det = client.get(f"/api/v1/users/{target_id}", headers=upd_only_hdr)
    assert det.status_code == 200
    assert det.json()["audit_history"] == []
    assert "failed_login_attempts" in det.json()["user"]

    # Custom role with findings.investigate ONLY cannot RESOLVE alert or verify version without additional perms
    _, inv_hdr = _create_custom_role_user(
        client,
        auth_headers["admin"],
        db_session,
        role_name="TRIAGE_ONLY",
        permissions=["dashboard.view", "findings.view", "findings.investigate"],
        employee_id="EMP-REG-TRIAGE",
        email="triage.only@company.internal",
        password="TriageOnly#2026!",
    )
    import_inventory_bytes(db_session, b"openssl\n", "triage_inv.txt")
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2026-99999",
            title="Regression triage test",
            description="Synthetic triage test.",
            primary_source_name="SYNTHETIC_FIXTURE",
            cvss_score=9.1,
            severity="CRITICAL",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor="openssl",
                    product="openssl",
                    package_name="openssl",
                    ecosystem="CPE",
                    version_end_excluding="3.0.15",
                )
            ],
        ),
    )
    db_session.commit()
    run_matching_engine(db_session)
    db_session.commit()
    match_row = db_session.scalar(select(TechnologyCVEMatch))
    assert match_row is not None

    a = Alert(
        alert_uid="ALT-REG-001",
        match_id=match_row.id,
        cve_id="CVE-2026-99999",
        technology_name="openssl",
        priority_level="P1",
        match_classification="POTENTIAL_MATCH",
        is_kev=False,
        status="NEW",
        fingerprint="fp-reg-001",
        trigger_reason="NEW_MATCH",
        summary_payload={},
    )
    db_session.add(a)
    db_session.commit()

    assert client.post(
        "/api/v1/alerts/ALT-REG-001/investigate",
        json={"action": "RESOLVE", "notes": "Attempting resolve without permission"},
        headers=inv_hdr,
    ).status_code == 403
    assert client.post(
        "/api/v1/alerts/ALT-REG-001/investigate",
        json={"action": "COMMENT", "notes": "Checking version", "verified_version": "3.0.14"},
        headers=inv_hdr,
    ).status_code == 403
    assert client.post(
        "/api/v1/alerts/ALT-REG-001/investigate",
        json={"action": "ACKNOWLEDGE", "notes": "Valid triage comment"},
        headers=inv_hdr,
    ).status_code == 200
    det_alert = client.get("/api/v1/alerts/ALT-REG-001", headers=inv_hdr)
    assert det_alert.status_code == 200
    assert det_alert.json()["alert_uid"] == "ALT-REG-001"


def test_auth_csrf_refresh_logout_enumeration_and_token_purpose_regressions(client, db_session, auth_headers):
    # Unknown username must return 401 (never 500 InvalidHashError) with identical response & security headers
    unknown_login = client.post(
        "/api/v1/auth/login",
        json={"username": "nonexistent_probe_user", "password": "WrongPassword!99"},
    )
    assert unknown_login.status_code == 401
    assert unknown_login.json().get("detail") == "Invalid credentials."
    assert unknown_login.headers.get("x-content-type-options") == "nosniff"
    from app.core.security import verify_password
    assert verify_password("WrongPassword!99", "invalid_hash_format") is False

    # Create user with SETUP_LINK (PENDING)
    res = client.post(
        "/api/v1/users",
        json={
            "employee_id": "EMP-REG-AUTH",
            "full_name": "Auth Reg",
            "email": "auth.reg@company.internal",
            "department": "IT",
            "designation": "Engineer",
            "role": "VIEWER",
            "password_mode": "SETUP_LINK",
        },
        headers=auth_headers["admin"],
    )
    assert res.status_code == 201
    uid = res.json()["user"]["id"]
    setup_tok = res.json()["setup_token"]

    # Pre-auth status enumeration check: bad password on PENDING account returns 401 (not 403)
    bad_pending = client.post("/api/v1/auth/login", json={"identifier": "auth.reg@company.internal", "password": "WrongPassword!99"})
    assert bad_pending.status_code == 401

    # Token purpose check: SETUP token rejected on /reset-password
    wrong_ep = client.post("/api/v1/auth/reset-password", json={"token": setup_tok, "new_password": "ValidStrong#2026"})
    assert wrong_ep.status_code == 400

    # Valid /setup-password activates account
    assert client.post("/api/v1/auth/setup-password", json={"token": setup_tok, "new_password": "ValidStrong#2026"}).status_code == 200

    # Pre-auth status enumeration check: bad password on SUSPENDED returns 401; correct password returns 403
    assert client.post(f"/api/v1/users/{uid}/suspend", headers=auth_headers["admin"]).status_code == 200
    assert client.post("/api/v1/auth/login", json={"identifier": "auth.reg@company.internal", "password": "WrongPassword!99"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"identifier": "auth.reg@company.internal", "password": "ValidStrong#2026"}).status_code == 403
    client.cookies.clear()

    # Reactivate and sign in to test CSRF on /refresh & /logout + locked refresh check
    assert client.post(f"/api/v1/users/{uid}/reactivate", headers=auth_headers["admin"]).status_code == 200
    login = client.post("/api/v1/auth/login", json={"identifier": "auth.reg@company.internal", "password": "ValidStrong#2026"})
    assert login.status_code == 200
    csrf = login.cookies.get("cvewatch_csrf")

    # Cookie-based refresh/logout WITHOUT X-CSRF-Token must fail 403
    assert client.post("/api/v1/auth/refresh").status_code == 403
    assert client.post("/api/v1/auth/logout").status_code == 403

    # Locked user cannot mint tokens via /auth/refresh
    u_row = db_session.get(User, uid)
    u_row.locked_until = datetime.now(timezone.utc) + timedelta(minutes=10)
    db_session.commit()
    assert client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf}).status_code == 423
    u_row.locked_until = None
    db_session.commit()

    # Valid CSRF logout succeeds
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    client.cookies.clear()

    # Admin reset revokes prior unused RESET tokens and rejects /setup-password
    r1 = client.post(f"/api/v1/users/{uid}/reset-password", json={"mode": "SETUP_LINK"}, headers=auth_headers["admin"])
    t1 = r1.json()["setup_token"]
    r2 = client.post(f"/api/v1/users/{uid}/reset-password", json={"mode": "SETUP_LINK"}, headers=auth_headers["admin"])
    t2 = r2.json()["setup_token"]
    assert client.post("/api/v1/auth/reset-password", json={"token": t1, "new_password": "AnotherStrong#2026"}).status_code == 400
    assert client.post("/api/v1/auth/setup-password", json={"token": t2, "new_password": "AnotherStrong#2026"}).status_code == 400
    assert client.post("/api/v1/auth/reset-password", json={"token": t2, "new_password": "AnotherStrong#2026"}).status_code == 200


def test_ssrf_push_redaction_and_scoped_counts_regressions(client, db_session, auth_headers):
    for bad_ep in (
        "http://127.0.0.1:8001/internal",
        "https://localhost/steal",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/webhook",
        "https://172.16.0.5/webhook",
        "https://192.168.1.10/webhook",
        "https://100.64.0.1/cgnat",
        "https://[::1]/loopback6",
        "https://[fe80::1]/ll6",
        "https://[fc00::1]/ula6",
        "https://[::ffff:127.0.0.1]/v4mapped",
        "https://[::ffff:169.254.169.254]/v4mapped-meta",
        "https://service.internal/push",
    ):
        ok, _ = validate_push_endpoint_url(bad_ep)
        assert ok is False, f"Failed to block {bad_ep}"
        res = client.post(
            "/api/v1/push/subscribe",
            json={"endpoint": bad_ep, "keys": {"p256dh": "BTestP256dhKeyValue123456", "auth": "TestAuthKey12"}},
            headers=auth_headers["auditor"],
        )
        assert res.status_code == 400

    # Redirects and DNS-rebinding pinning in _SafePushSession
    import pytest
    import requests
    from app.services.browser_push_service import _SafePushSession

    safe_sess = _SafePushSession()
    with pytest.raises(ValueError, match="redirects are forbidden"):
        safe_sess.resolve_redirects(None, None)

    # Simulate DNS rebinding: domain resolves to public IP during _SafePushSession.send -> request pinned to IP (not re-resolved)
    import socket
    orig_getaddrinfo = socket.getaddrinfo
    captured_urls = []
    captured_hosts = []

    def fake_pub_dns(host, port, *args, **kwargs):
        if host == "push.rebind-test.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        return orig_getaddrinfo(host, port, *args, **kwargs)

    class FakeResp:
        is_redirect = True
        status_code = 302
        headers = {"Location": "https://169.254.169.254/latest"}

    import unittest.mock as umock
    with umock.patch("socket.getaddrinfo", side_effect=fake_pub_dns):
        with umock.patch.object(requests.Session, "send", return_value=FakeResp()) as mock_super_send:
            prep = safe_sess.prepare_request(requests.Request("POST", "https://push.rebind-test.example/send"))
            with pytest.raises(ValueError, match="redirects are forbidden"):
                safe_sess.send(prep)
            sent_req = mock_super_send.call_args[0][0]
            captured_urls.append(sent_req.url)
            captured_hosts.append(sent_req.headers.get("Host"))
    assert captured_urls[0].startswith("https://93.184.216.34/")
    assert captured_hosts[0] == "push.rebind-test.example"

    # Error redaction strips push endpoint capability URLs and VAPID private key
    err = sanitize_push_error(
        "Failed calling https://fcm.googleapis.com/fcm/send/SECRET_CAP_TOKEN with PrivKey123",
        private_key="PrivKey123",
    )
    assert "SECRET_CAP_TOKEN" not in err
    assert "PrivKey123" not in err

    # Scope=mine returns counts scoped ONLY to caller
    admin_res = client.post(
        "/api/v1/push/subscribe",
        json={"endpoint": "https://fcm.googleapis.com/fcm/send/admin-sub-unique-1", "keys": {"p256dh": "BTestP256dhKeyValue123456", "auth": "TestAuthKey12"}},
        headers=auth_headers["admin"],
    )
    assert admin_res.status_code == 201
    auditor_mine = client.get("/api/v1/push/subscriptions?scope=mine", headers=auth_headers["auditor"])
    assert auditor_mine.status_code == 200
    assert auditor_mine.json()["counts"]["ACTIVE"] == 0


def test_csv_xlsx_formula_injection_audit_redaction_and_sse_auth_regressions(client, db_session, auth_headers, monkeypatch):
    # Formula neutralization helper across prefixes, whitespace, and control characters
    for dangerous in (
        "=CMD|' /C calc'!A0",
        " +SUM(A1:A2)",
        "-1+1",
        "@SUM(1+1)",
        "\t=cmd|'/C calc'!A0",
        "\r\n=IMPORTXML()",
        "\x0b=1+1",
        "\x0c+1",
        "\x00=1+1",
    ):
        san = sanitize_spreadsheet_cell(dangerous)
        assert isinstance(san, str) and san.startswith("'"), f"Failed to neutralize {dangerous!r}"
        assert "\x00" not in san
    assert sanitize_spreadsheet_cell(9.8) == 9.8

    # Inject packages with formula payloads and confirm CSV/XLSX sanitize them as string cells
    import_inventory_bytes(db_session, b"=cmd|'/C calc'!A0\n\t=1+1\n   +SUM(A1:A2)\n", "formula_inv.txt")
    db_session.commit()

    inv_csv = client.get("/api/v1/inventory/export.csv", headers=auth_headers["admin"]).text
    assert ",'=cmd|" in inv_csv or "\n'=cmd|" in inv_csv
    assert "'=1+1" in inv_csv or "'\t=1+1" in inv_csv

    xlsx_bytes, _, _ = generate_report_bytes(db_session, "full_inventory", "xlsx")
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes))
    ws = wb.active
    assert ws is not None
    formula_cells = [
        cell
        for row in ws.iter_rows()
        for cell in row
        if isinstance(cell.value, str) and "cmd|'/C calc'" in cell.value
    ]
    assert len(formula_cells) >= 1
    assert all(isinstance(c.value, str) and c.value.startswith("'=cmd|") and c.data_type == "s" for c in formula_cells)

    # Audit log redacts sensitive keys automatically
    entry = record_audit_log(
        db_session,
        actor_username="tester",
        actor_role="SUPER_ADMIN",
        action="TEST_AUDIT_REDACT",
        resource_type="user",
        details={"temporary_password": "LeakPassword!", "nested": {"vapid_private_key": "LeakKey!"}, "safe": "ok"},
    )
    assert entry.details_json is not None
    assert entry.details_json["temporary_password"] == "[REDACTED]"
    assert entry.details_json["nested"]["vapid_private_key"] == "[REDACTED]"
    assert entry.details_json["safe"] == "ok"

    # Custom role without dashboard.view rejected on SSE
    _, nodash_hdr = _create_custom_role_user(
        client,
        auth_headers["admin"],
        db_session,
        role_name="NO_DASH_ROLE",
        permissions=["reports.view"],
        employee_id="EMP-REG-ND",
        email="nodash@company.internal",
        password="NoDashRole#2026!",
    )
    sse_403 = client.get("/api/v1/realtime/events?once=true", headers=nodash_hdr)
    assert sse_403.status_code == 403

    # Malformed webhook returns clean 400 (not 500)
    raw = b"{not-valid-json"
    from app.core.config import get_settings
    monkeypatch.setenv("WHATSAPP_APP_SECRET", "test-wh-secret")
    get_settings.cache_clear()
    try:
        sig = "sha256=" + hmac.new(b"test-wh-secret", raw, hashlib.sha256).hexdigest()
        bad_wh = client.post("/api/v1/webhooks/whatsapp", content=raw, headers={"X-Hub-Signature-256": sig})
        assert bad_wh.status_code == 400
    finally:
        get_settings.cache_clear()


def test_matching_version_eval_and_outbox_recovery_regressions(db_session):
    # dpkg order: letters sort before punctuation ('1.0a' < '1.0.1')
    assert compare_dpkg_versions("1.0a", "1.0.1") == -1
    assert compare_dpkg_versions("1.0.1", "1.0a") == 1

    # Linux Ubuntu tech must NOT match Windows MSRC advisory, and STALE version cannot become NOT_AFFECTED
    import_inventory_bytes(db_session, b"Application,version,os\nopenssl,3.0.2-0ubuntu1.10,Ubuntu jammy\n", "u_host.csv")
    # Re-import partial without openssl as complete_snapshot so it becomes STALE
    tech_row = db_session.scalar(select(Technology))
    assert tech_row is not None
    tech_row.version_status = "STALE"

    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-REG-2099-0001",
            title="Cross-OS and STALE guard",
            description="Synthetic test.",
            primary_source_name="UBUNTU_USN",
            cvss_score=7.5,
            severity="HIGH",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="MSRC",
                    vendor="microsoft",
                    product="openssl",
                    package_name="openssl",
                    ecosystem="Windows",
                    fixed_version="9.9.9",
                    affected_status="FIXED",
                ),
                NormalizedAffectedProduct(
                    source_name="UBUNTU_USN",
                    vendor="ubuntu",
                    product="openssl",
                    package_name="openssl",
                    ecosystem="Ubuntu",
                    distro_release="jammy",
                    fixed_version="3.0.2-0ubuntu1.5",
                    affected_status="FIXED",
                ),
            ],
        ),
    )
    db_session.commit()
    run_matching_engine(db_session)
    db_session.commit()

    m = db_session.scalar(select(TechnologyCVEMatch))
    assert m is not None
    # Because version_status == STALE, must remain POTENTIAL_MATCH (NEVER cleared as NOT_AFFECTED!)
    assert m.match_classification == "POTENTIAL_MATCH"

    # Outbox crash recovery resets PROCESSING NotificationDelivery & Telegram retry skips test deliveries and exhausts to FAILED
    tg_rec = TelegramRecipient(
        full_name="Retry Rec",
        role_title="SOC",
        telegram_chat_id="11223344",
        status="APPROVED",
        is_active=True,
    )
    db_session.add(tg_rec)
    db_session.flush()

    proc_d = NotificationDelivery(
        recipient_id=tg_rec.id,
        channel="TELEGRAM",
        is_test=False,
        status="PROCESSING",
        attempt_count=5,
        severity_label="HIGH",
        rendered_message="alert body",
        status_history=[],
    )
    test_retry_d = NotificationDelivery(
        recipient_id=tg_rec.id,
        channel="TELEGRAM",
        is_test=True,
        test_ref="TEST-SKIP",
        status="RETRY_PENDING",
        attempt_count=1,
        severity_label="TEST",
        rendered_message="test body",
        status_history=[],
    )
    db_session.add_all([proc_d, test_retry_d])
    db_session.commit()

    recover_stale_outbox_events(db_session)
    db_session.refresh(proc_d)
    assert proc_d.status == "RETRY_PENDING"

    fake_tg = TelegramBotClient(enabled=True, bot_token="123456:FakeBotTokenForRetryTestOnly", max_retries=1)
    process_pending_outbox_events(db_session, telegram_client=fake_tg, push_client=WebPushClient(enabled=False))
    db_session.refresh(proc_d)
    db_session.refresh(test_retry_d)
    assert proc_d.status == "FAILED"
    assert test_retry_d.status == "RETRY_PENDING"  # test alert untouched by background retry


def test_live_only_alert_gate_and_cross_package_cve_dedupe_regressions(db_session, monkeypatch):
    import httpx
    from app.core.config import get_settings
    from app.notifications.alert_service import process_alerts_and_notifications
    from app.risk.engine import run_risk_prioritization

    # 1. Offline / non-live gate: must NEVER allow background delivery when app is not live or scheduler is disabled
    set_application_live(False)
    assert is_live_alert_delivery_allowed() is False
    monkeypatch.setenv("SCHEDULER_ENABLED", "false")
    get_settings.cache_clear()
    try:
        set_application_live(True)
        assert is_live_alert_delivery_allowed() is False
    finally:
        set_application_live(False)
        get_settings.cache_clear()

    # 2. Cross-package CVE dedupe: 1 CRITICAL CVE matching 4 kernel metapackages -> store all alerts, send ONLY 1 alert per recipient
    import_inventory_bytes(
        db_session,
        b"Application,version\nkernel,6.8.0-10\nlinux-generic,6.8.0-10\nlinux-image-generic,6.8.0-10\nlinux-generic-hwe-22.04,6.8.0-10\n",
        "kernel_variants.csv",
    )
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-2099-8888",
            title="Linux kernel cross-package dedupe test",
            description="Synthetic kernel advisory.",
            primary_source_name="NVD",
            cvss_score=9.8,
            severity="CRITICAL",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor="linux",
                    product=pkg,
                    package_name=pkg,
                    ecosystem="CPE",
                    version_end_excluding="6.9.0",
                )
                for pkg in ("kernel", "linux-generic", "linux-image-generic", "linux-generic-hwe-22.04")
            ],
        ),
    )
    db_session.commit()
    run_matching_engine(db_session)
    run_risk_prioritization(db_session)
    db_session.commit()

    tg_rec = TelegramRecipient(
        full_name="Dedupe Tester",
        role_title="SOC",
        telegram_chat_id="555444333",
        status="APPROVED",
        is_active=True,
        min_priority="P3",
    )
    db_session.add(tg_rec)
    db_session.flush()

    push_sub = BrowserPushSubscription(
        user_id=1,
        endpoint="https://fcm.googleapis.com/fcm/send/fake-dedupe-token",
        endpoint_hash=hashlib.sha256(b"https://fcm.googleapis.com/fcm/send/fake-dedupe-token").hexdigest(),
        p256dh_key="BOrFakeP256KeyForDedupeTest",
        auth_key="FakeAuthSecret",
        status="ACTIVE",
        is_active=True,
    )
    db_session.add(push_sub)
    db_session.commit()

    # Offline scan (async_outbox=True while app is NOT live) stores alerts & outbox without calling trigger_async_outbox_worker
    set_application_live(False)
    stats_offline = process_alerts_and_notifications(db_session, async_outbox=True)
    db_session.commit()
    assert stats_offline["alerts_created"] == 4
    assert stats_offline["outbox_events_created"] == 1  # Deduplicated from 4 kernel alerts down to 1 outbox event
    assert stats_offline["telegram_sent"] == 0
    assert stats_offline["push_sent"] == 0

    trigger_async_outbox_worker()  # No-op when app is not live

    # Now drain outbox with mock clients: sends exactly 1 Telegram + 1 Push
    tg_calls = []
    push_calls = []

    def tg_handler(request: httpx.Request) -> httpx.Response:
        tg_calls.append(request)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 7700 + len(tg_calls)}})

    tg_client = TelegramBotClient(
        enabled=True,
        bot_token="123456:FakeBotTokenForDedupeTestOnly",
        transport=httpx.MockTransport(tg_handler),
    )
    wp_client = WebPushClient(
        enabled=True,
        vapid_public_key="BPub",
        vapid_private_key="BPriv",
        sender_fn=lambda **kwargs: push_calls.append(kwargs),
    )
    res_drain = process_pending_outbox_events(db_session, telegram_client=tg_client, push_client=wp_client)
    db_session.commit()
    assert res_drain["telegram_sent"] == 1
    assert res_drain["push_sent"] == 1

    # Even if another NEW_MATCH alert/outbox row for the SAME cve_id arrives later, recipient must NOT receive duplicates
    extra_alert = Alert(
        alert_uid="ALT-DEDUPE-EXTRA",
        fingerprint="fp-dedupe-extra",
        match_id=db_session.scalars(select(TechnologyCVEMatch.id)).first(),
        cve_id="CVE-2099-8888",
        technology_name="linux-headers-generic",
        priority_level="P1",
        match_classification="POTENTIAL_MATCH",
        is_kev=False,
        status="OPEN",
        trigger_reason="NEW_MATCH",
        summary_payload={"severity": "CRITICAL", "cvss_score": 9.8},
    )
    db_session.add(extra_alert)
    db_session.flush()
    extra_ev = NotificationOutboxEvent(
        event_uid="EVT-DEDUPE-EXTRA",
        event_type="ALERT_CREATED",
        alert_id=extra_alert.id,
        cve_id="CVE-2099-8888",
        severity="CRITICAL",
        priority_level="P1",
        payload_json={"alert_uid": extra_alert.alert_uid},
        status="PENDING",
    )
    db_session.add(extra_ev)
    db_session.commit()

    res_dup = process_pending_outbox_events(db_session, telegram_client=tg_client, push_client=wp_client)
    db_session.commit()
    assert res_dup["telegram_sent"] == 0
    assert res_dup["push_sent"] == 0
    assert len(tg_calls) == 1
    assert len(push_calls) == 1


def test_only_newly_released_cves_trigger_live_notifications(db_session):
    """Past CVEs and undated Debian Tracker rows stay in DB/dashboard without firing automated alerts."""
    from app.risk.engine import run_risk_prioritization

    admin = db_session.scalar(select(User).where(User.username == "admin"))
    now_utc = datetime.now(timezone.utc)

    import_inventory_bytes(db_session, b"Application,version\nopenssl,1.1.1k\n", "recency_inv.csv")
    db_session.add(
        TelegramRecipient(
            user_id=admin.id,
            full_name="SecOps Lead",
            role_title="SOC",
            telegram_chat_id="999001122",
            status="APPROVED",
            is_active=True,
            min_priority="P3",
        )
    )
    ep_recency = "https://updates.push.services.mozilla.com/wpush/v2/recency-test-sub"
    db_session.add(
        BrowserPushSubscription(
            user_id=admin.id,
            endpoint=ep_recency,
            endpoint_hash=hashlib.sha256(ep_recency.encode("utf-8")).hexdigest(),
            p256dh_key="BPubKey",
            auth_key="AuthKey",
            device_label="Test Browser",
            status="ACTIVE",
            is_active=True,
        )
    )
    db_session.add(
        SecurityRecipient(
            full_name="OnCall",
            whatsapp_number_e164="+919876543210",
            whatsapp_number_masked="+91******3210",
            whatsapp_number_hash=hashlib.sha256(b"+919876543210").hexdigest(),
            is_allowlisted=True,
            min_priority="P3",
        )
    )

    past_cve = NormalizedCVE(
        cve_id="CVE-2026-99001",
        title="Past OpenSSL issue modified today",
        description="Published 10 days ago, only modified today.",
        cvss_score=9.8,
        severity="CRITICAL",
        published_at=now_utc - timedelta(days=10),
        last_modified_at=now_utc - timedelta(hours=1),
        primary_source_name="NVD",
        affected_products=[
            NormalizedAffectedProduct(
                source_name="NVD",
                vendor="openssl",
                product="openssl",
                package_name="openssl",
                ecosystem="CPE",
                version_end_excluding="3.0.0",
            )
        ],
    )
    from app.collectors.cvss_utils import NormalizedCVSSMetric

    undated_debian_cve = NormalizedCVE(
        cve_id="CVE-2026-99002",
        title="Undated Debian Tracker OpenSSL bug",
        description="Debian security tracker record without publish date.",
        cvss_score=9.8,
        severity="CRITICAL",
        published_at=None,
        last_modified_at=now_utc - timedelta(hours=1),
        primary_source_name="DEBIAN_TRACKER",
        cvss_metrics=[
            NormalizedCVSSMetric(
                cvss_version="3.1",
                source_name="NVD",
                metric_type="Secondary",
                base_score=9.8,
                severity="CRITICAL",
                provenance_status="VERIFIED",
            )
        ],
        affected_products=[
            NormalizedAffectedProduct(
                source_name="DEBIAN_TRACKER",
                vendor="debian",
                product="openssl",
                package_name="openssl",
                ecosystem="DEB",
                version_end_excluding="3.0.0",
            )
        ],
    )
    fresh_cve = NormalizedCVE(
        cve_id="CVE-2026-99003",
        title="Freshly released OpenSSL RCE",
        description="Newly published within 2 hours.",
        cvss_score=9.8,
        severity="CRITICAL",
        published_at=now_utc - timedelta(hours=2),
        last_modified_at=now_utc - timedelta(hours=1),
        primary_source_name="NVD",
        affected_products=[
            NormalizedAffectedProduct(
                source_name="NVD",
                vendor="openssl",
                product="openssl",
                package_name="openssl",
                ecosystem="CPE",
                version_end_excluding="3.0.0",
            )
        ],
    )
    recent_kev_cve = NormalizedCVE(
        cve_id="CVE-2025-99004",
        title="Older OpenSSL CVE newly added to CISA KEV",
        description="Old publish date but added to CISA KEV today.",
        cvss_score=9.8,
        severity="CRITICAL",
        published_at=now_utc - timedelta(days=90),
        last_modified_at=now_utc - timedelta(hours=1),
        is_kev=True,
        kev_date_added=now_utc.date().isoformat(),
        primary_source_name="CISA_KEV",
        affected_products=[
            NormalizedAffectedProduct(
                source_name="CISA_KEV",
                vendor="openssl",
                product="openssl",
                package_name="openssl",
                ecosystem="CPE",
                version_end_excluding="3.0.0",
            )
        ],
    )

    for item in (past_cve, undated_debian_cve, fresh_cve, recent_kev_cve):
        upsert_normalized_cve(db_session, item)
    db_session.commit()

    run_matching_engine(db_session)
    run_risk_prioritization(db_session)
    db_session.commit()

    tg_payloads = []
    push_calls = []

    def tg_handler(request: httpx.Request) -> httpx.Response:
        tg_payloads.append(request.content.decode("utf-8", errors="ignore"))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 8800 + len(tg_payloads)}})

    wa_client = WhatsAppCloudClient()
    tg_client = TelegramBotClient(
        enabled=True,
        bot_token="123456:FakeBotTokenForRecencyTestOnly",
        transport=httpx.MockTransport(tg_handler),
    )
    wp_client = WebPushClient(
        enabled=True,
        vapid_public_key="BPub",
        vapid_private_key="BPriv",
        sender_fn=lambda **kwargs: push_calls.append(kwargs),
    )

    stats = process_alerts_and_notifications(
        db_session,
        whatsapp_client=wa_client,
        telegram_client=tg_client,
        push_client=wp_client,
        async_outbox=False,
    )
    db_session.commit()

    all_alerts = {a.cve_id: a for a in db_session.scalars(select(Alert)).all()}
    assert set(all_alerts.keys()) == {"CVE-2026-99001", "CVE-2026-99002", "CVE-2026-99003", "CVE-2025-99004"}
    assert stats["alerts_created"] == 4
    assert stats["outbox_events_created"] == 2
    assert stats["telegram_sent"] == 2
    assert stats["push_sent"] == 2
    assert stats["notifications_sent"] == 6  # 2 WhatsApp + 2 Telegram + 2 Push

    outbox_cves = {e.cve_id for e in db_session.scalars(select(NotificationOutboxEvent)).all()}
    assert outbox_cves == {"CVE-2026-99003", "CVE-2025-99004"}
    joined_tg = "\n".join(tg_payloads)
    assert "CVE-2026-99003" in joined_tg
    assert "CVE-2025-99004" in joined_tg
    assert "CVE-2026-99001" not in joined_tg
    assert "CVE-2026-99002" not in joined_tg


def test_safe_push_session_allows_non_redirect_responses_and_blocks_3xx_redirects():
    """_SafePushSession must allow 201/400 Web Push responses while raising on HTTP redirects."""
    session = _SafePushSession()
    req = SimpleNamespace(url="https://fcm.googleapis.com/fcm/send/test")

    for status in (201, 400, 404, 410):
        resp = SimpleNamespace(is_redirect=False, status_code=status)
        assert list(session.resolve_redirects(resp, req)) == []

    for redir_status in (301, 302, 307, 308):
        redir_resp = SimpleNamespace(is_redirect=True, status_code=redir_status)
        with pytest.raises(ValueError, match="HTTP redirects are forbidden"):
            list(session.resolve_redirects(redir_resp, req))
