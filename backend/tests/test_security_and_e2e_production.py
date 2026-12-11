"""Phase 10 & Phase 13 Automated Tests: Security Hardening, Production Config Guards, and Full Synthetic E2E Workflow."""

import logging

import pytest
from sqlalchemy import select

import app.api.deps as deps_mod
from app.core.config import Settings
from app.core.logging_config import RedactingFilter
from app.core.security import hash_token_sha256
from app.matching.engine import run_matching_engine
from app.models.alerts import Alert
from app.models.cve import AffectedProduct, CVE
from app.models.notifications import BrowserPushSubscription
from app.models.system import AuditLog, User
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.notifications.alert_service import process_alerts_and_notifications
from app.risk.engine import run_risk_prioritization
from app.services.browser_push_service import WebPushClient
from app.services.realtime_notifications import process_pending_outbox_events
from app.services.telegram_service import TelegramBotClient


@pytest.fixture(autouse=True)
def _clear_rate_buckets():
    deps_mod._rate_buckets.clear()
    deps_mod._login_rate_buckets.clear()
    yield
    deps_mod._rate_buckets.clear()
    deps_mod._login_rate_buckets.clear()


def test_security_headers_wildcard_cors_sqli_and_redaction(client, auth_headers):
    # 1. Production safety rejects wildcard CORS '*'
    with pytest.raises(ValueError, match="ALLOWED_ORIGINS"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="postgresql+psycopg://u:p@localhost:5432/db",
            JWT_SECRET_KEY="A" * 40,
            BOOTSTRAP_ADMIN_PASSWORD="StrongProdPassword!123",
            DEBUG=False,
            ALLOWED_ORIGINS="*",
        )

    # 2. HTTP security headers & no-store cache on auth/users routes
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers.get("x-content-type-options") == "nosniff"
    assert health.headers.get("x-frame-options") == "DENY"
    assert health.headers.get("permissions-policy") is not None
    assert "frame-ancestors 'none'" in (health.headers.get("content-security-policy") or "")

    me = client.get("/api/v1/auth/me", headers=auth_headers["admin"])
    assert me.status_code == 200
    assert "no-store" in (me.headers.get("cache-control") or "")

    # 3. SQL injection payloads in search parameters never trigger SQL errors
    sqli = client.get("/api/v1/cves?search=' OR 1=1; DROP TABLE users;--", headers=auth_headers["admin"])
    assert sqli.status_code == 200
    assert isinstance(sqli.json()["items"], list)

    # 5. Weak passwords (<12 chars or lacking special characters) are rejected cleanly
    assert client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "StrongPass123!", "new_password": "Short1!"},
        headers=auth_headers["admin"],
    ).status_code in (400, 422)
    assert client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "StrongPass123!", "new_password": "NoSpecialChar123"},
        headers=auth_headers["admin"],
    ).status_code == 400

    # 6. Secret redaction strips bot tokens, Bearer tokens, private keys, and secrets
    filt = RedactingFilter()
    rec = logging.LogRecord(
        name="sec",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Authorization: Bearer secretJwt123 bot999999:ABCdef_GhIjKlMnOpQrStUvWxYz temporary_password=TempSecret!99 -----BEGIN PRIVATE KEY-----secret-----END PRIVATE KEY-----",
        args=(),
        exc_info=None,
    )
    filt.filter(rec)
    assert "secretJwt123" not in rec.msg
    assert "ABCdef_GhIjKlMnOpQrStUvWxYz" not in rec.msg
    assert "TempSecret!99" not in rec.msg
    assert "-----BEGIN PRIVATE KEY-----secret" not in rec.msg


def test_end_to_end_synthetic_employee_inventory_cve_alert_and_notifications(client, db_session, auth_headers):
    # 1. Admin creates test employee & employee logs in + completes forced password change
    emp = client.post(
        "/api/v1/users",
        json={
            "employee_id": "EMP-E2E-1",
            "full_name": "E2E Synthetic Analyst",
            "email": "e2e.analyst@company.internal",
            "department": "SOC",
            "designation": "Analyst",
            "role": "SECURITY_ANALYST",
            "account_status": "ACTIVE",
            "password_mode": "TEMP_PASSWORD",
            "force_password_change": True,
        },
        headers=auth_headers["admin"],
    )
    assert emp.status_code == 201
    temp_pwd = emp.json()["temporary_password"]
    emp_user_id = emp.json()["user"]["id"]

    l1 = client.post("/api/v1/auth/login", json={"identifier": "e2e.analyst@company.internal", "password": temp_pwd})
    assert l1.status_code == 200
    csrf1 = l1.cookies.get("cvewatch_csrf")
    chg = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": temp_pwd, "new_password": "E2EAnalyst#Strong2026"},
        headers={"X-CSRF-Token": csrf1},
    )
    assert chg.status_code == 200
    client.cookies.clear()

    l2 = client.post("/api/v1/auth/login", json={"identifier": "EMP-E2E-1", "password": "E2EAnalyst#Strong2026"})
    assert l2.status_code == 200
    emp_hdr = {"Authorization": f"Bearer {l2.json()['access_token']}", "X-CSRF-Token": l2.cookies.get("cvewatch_csrf")}
    client.cookies.clear()

    # Employee can import inventory, cannot access /users
    assert client.get("/api/v1/users", headers=emp_hdr).status_code == 403

    # 2. Employee imports synthetic technology inventory
    csv_bytes = b"package_name,installed_version,os_clue,package_ecosystem\nopenssl,3.0.13,ubuntu,deb\n"
    imp = client.post(
        "/api/v1/inventory/import?import_mode=partial_update",
        files={"file": ("synthetic_e2e.csv", csv_bytes, "text/csv")},
        headers=emp_hdr,
    )
    assert imp.status_code == 200
    assert imp.json()["unique_technologies_added"] >= 1

    # 3. Seed synthetic CRITICAL CVE matching openssl < 3.0.14
    cve = CVE(
        cve_id="CVE-2099-90001",
        title="Synthetic E2E OpenSSL Buffer Overflow",
        description="Synthetic vulnerability for E2E verification.",
        cvss_score=9.8,
        cvss_version="3.1",
        severity="CRITICAL",
        is_kev=True,
        primary_source_name="NVD",
        exploitation_status="KNOWN_EXPLOITED",
    )
    db_session.add(cve)
    db_session.flush()
    db_session.add(
        AffectedProduct(
            cve_pk=cve.id,
            source_name="NVD",
            vendor="openssl",
            product="openssl",
            package_name="openssl",
            ecosystem="deb",
            version_start_including="3.0.0",
            version_end_excluding="3.0.14",
            fixed_version="3.0.14",
            affected_status="AFFECTED",
        )
    )

    # 4. Bind approved Telegram recipient & active Browser Push subscription to synthetic employee
    rec = TelegramRecipient(
        user_id=emp_user_id,
        full_name="E2E Synthetic Analyst",
        role_title="Analyst",
        telegram_chat_id="777888999",
        status="APPROVED",
        is_active=True,
        min_priority="P2",
    )
    sub = BrowserPushSubscription(
        user_id=emp_user_id,
        endpoint="https://push.example.invalid/e2e-sub",
        endpoint_hash=hash_token_sha256("https://push.example.invalid/e2e-sub"),
        p256dh_key="BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7Dk=",
        auth_key="tBHItJI5svbpez7KI4CCXg==",
        device_label="E2E Browser",
        status="ACTIVE",
        is_active=True,
    )
    db_session.add_all([rec, sub])
    db_session.commit()

    # 5. Match -> Risk -> Alert -> Transactional Outbox
    match_res = run_matching_engine(db_session)
    assert match_res["created"] >= 1
    run_risk_prioritization(db_session)
    alert_res = process_alerts_and_notifications(db_session, async_outbox=True)
    assert alert_res["alerts_created"] >= 1
    assert alert_res["outbox_events_created"] >= 1
    db_session.commit()

    # 6. Process outbox with mocked Telegram & WebPush providers
    tg_calls = []
    wp_calls = []

    import json as _json
    import httpx

    def fake_tg_handler(request: httpx.Request) -> httpx.Response:
        tg_calls.append(_json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 4242}})

    tg_mock = TelegramBotClient(
        enabled=True,
        bot_token="123456:TESTTOKEN_ABCDEFGHIJKLMNOPQR",
        transport=httpx.MockTransport(fake_tg_handler),
    )
    wp_mock = WebPushClient(
        enabled=True,
        vapid_public_key="BPublicKey123456",
        vapid_private_key="PrivateKey123456",
        sender_fn=lambda **kw: wp_calls.append(kw),
    )

    drain = process_pending_outbox_events(db_session, telegram_client=tg_mock, push_client=wp_mock)
    db_session.commit()
    assert drain["telegram_sent"] == 1
    assert drain["push_sent"] == 1
    assert len(tg_calls) == 1
    assert len(wp_calls) == 1

    # 7. Verify Notification History via API & zero duplicates on second scan cycle
    hist = client.get("/api/v1/notifications/history", headers=emp_hdr)
    assert hist.status_code == 200
    items = hist.json()["items"]
    assert len(items) == 2
    assert {i["channel"] for i in items} == {"TELEGRAM", "BROWSER_PUSH"}
    assert all(i["notification_type"] == "REAL_ALERT" and i["status"] == "ACCEPTED" for i in items)

    # Second alert generation pass on unchanged findings sends 0 duplicates
    alert_res2 = process_alerts_and_notifications(db_session, async_outbox=True)
    assert alert_res2["alerts_created"] == 0
    assert alert_res2["outbox_events_created"] == 0

    # Verify AuditLogs recorded import, creation, login, pwd change
    audits = db_session.scalars(select(AuditLog)).all()
    acts = {a.action for a in audits}
    assert {"USER_CREATED", "IMPORT_INVENTORY", "LOGIN_SUCCESS", "FIRST_LOGIN_PASSWORD_CHANGED"}.issubset(acts)
