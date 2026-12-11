"""Automated tests for Structured CVE Alert Format, Static Simulation, and 90-Day Telegram Linking."""

from datetime import datetime, timedelta, timezone
import json

import httpx
from pywebpush import WebPushException
from sqlalchemy import select

from app.api.routes.browser_push import get_push_client
from app.api.routes.telegram import get_telegram_client
from app.core.config import Settings, get_settings
from app.main import app
from app.models.alerts import Alert
from app.models.cve import CVE
from app.models.matching import TechnologyCVEMatch
from app.models.notifications import BrowserPushSubscription
from app.models.telegram import NotificationDelivery, TelegramLinkToken, TelegramRecipient
from app.services.browser_push_service import WebPushClient, build_push_alert_payload
from app.services.telegram_service import (
    TelegramBotClient,
    format_telegram_cve_alert,
    hash_link_token,
)


FAKE_BOT_TOKEN = "999888777:AAFakeUnitTestBotToken_DoNotUseRealSecrets00"


# ---------------------------------------------------------------------------
# 1. Structured CVE Alert Format Tests (Telegram & Browser Push)
# ---------------------------------------------------------------------------

def test_structured_critical_cve_complete_details():
    msg = format_telegram_cve_alert(
        alert_uid="ALT-CRIT001",
        cve_id="CVE-2026-10001",
        package_name="OpenSSL",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_version="3.1",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        is_kev=True,
        kev_due_date="2026-12-25",
        kev_ransomware_use="Known",
        match_classification="CONFIRMED_AFFECTED",
        priority_level="P1",
        vulnerability_name="OpenSSL Heap Buffer Overflow",
        ecosystem="Linux / apt",
        installed_version="3.0.10",
        version_status="EXPLICIT_VERIFIED",
        affected_range=">= 3.0.0, < 3.0.14",
        fixed_version="3.0.14",
        cwe_id="CWE-120",
        exploitation_status="KNOWN_EXPLOITED",
        epss_score=0.942,
        risk_score=96.5,
        risk_label="Critical",
        short_summary="Remote code execution via malformed TLS handshake.",
        recommended_action="Upgrade openssl to >= 3.0.14.",
        references_list=["https://openssl.org/news/secadv/20260101.txt"],
        finding_status="OPEN",
        dashboard_url="https://cve-watch.example.org",
        timezone_name="UTC",
        parse_mode="HTML",
    )
    assert len(msg) <= 4096
    assert "TECHSTACK CVE WATCH — SECURITY ALERT" in msg
    assert "1. Vulnerability Information" in msg
    assert "CVE-2026-10001" in msg
    assert "OpenSSL Heap Buffer Overflow" in msg
    assert "CVSS Score: 9.8" in msg
    assert "CVSS Version: 3.1" in msg
    assert "2. Affected Technology" in msg
    assert "Installed Version: 3.0.10" in msg
    assert "Affected Version Range: &gt;= 3.0.0, &lt; 3.0.14" in msg
    assert "Fixed Version: 3.0.14" in msg
    assert "Vulnerability Type: CWE-120" in msg
    assert "Attack Vector: Network" in msg
    assert "CISA KEV Status: YES" in msg
    assert "Confidentiality: High / Integrity: High / Availability: High" in msg
    assert "CONFIRMED_AFFECTED" in msg
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-10001" in msg
    assert "https://openssl.org/news/secadv/20260101.txt" in msg
    assert "https://cve-watch.example.org/?section=alerts&amp;alert=ALT-CRIT001" in msg


def test_high_missing_cvss_unknown_version_potential_and_missing_advisory():
    msg = format_telegram_cve_alert(
        alert_uid="ALT-HIGH002",
        cve_id="CVE-2026-20002",
        package_name="nginx",
        severity="HIGH",
        cvss_score=None,
        is_kev=False,
        match_classification="POTENTIAL_MATCH",
        priority_level="P2",
        installed_version=None,
        version_status="UNKNOWN",
        short_summary="Potential exposure when running unpatched configuration.",
        recommended_action=None,
        references_list=[],
        dashboard_url="not-a-valid-url",
        parse_mode="HTML",
    )
    assert "Severity: <b>HIGH</b>" in msg
    assert "CVSS Score: Not available" in msg
    assert "CVSS Version: Not available" in msg
    assert "Installed Version: UNKNOWN" in msg
    assert "POTENTIAL_MATCH" in msg
    assert "Vendor Advisory: Not available" in msg
    assert "CISA KEV Status: NO" in msg
    # Invalid dashboard URL must NOT generate a broken href link
    assert "<a href=" not in msg
    assert "not-a-valid-url" not in msg


def test_long_description_truncation_and_markdown_v2_escaping():
    huge_desc = "Vulnerability detail word " * 350
    msg_html = format_telegram_cve_alert(
        alert_uid="ALT-LONG003",
        cve_id="CVE-2026-30003",
        package_name="curl",
        severity="CRITICAL",
        cvss_score=9.1,
        is_kev=False,
        match_classification="CONFIRMED_AFFECTED",
        priority_level="P1",
        short_summary=huge_desc,
        recommended_action="Upgrade curl.",
        dashboard_url="https://cve-watch.internal",
        parse_mode="HTML",
    )
    assert len(msg_html) <= 4096
    assert "CVE-2026-30003" in msg_html
    assert "ALT-LONG003" in msg_html

    msg_md2 = format_telegram_cve_alert(
        alert_uid="ALT-MD004",
        cve_id="CVE-2026-40004",
        package_name="libssl1.1 (custom_pkg)",
        severity="HIGH",
        cvss_score=7.5,
        is_kev=False,
        match_classification="POTENTIAL_MATCH",
        priority_level="P2",
        short_summary="Issue in v1.2.3 [test]!",
        recommended_action="Check vendor!",
        dashboard_url="",
        parse_mode="MarkdownV2",
    )
    assert len(msg_md2) <= 4096
    assert r"libssl1\.1 \(custom\_pkg\)" in msg_md2
    assert r"v1\.2\.3 \[test\]\!" in msg_md2


def test_browser_push_concise_format():
    p = build_push_alert_payload(
        alert_uid="ALT-PUSH01",
        cve_id="CVE-2026-50005",
        package_name="OpenJDK",
        severity="CRITICAL",
        cvss_score=9.8,
        priority_level="P1",
        match_classification="POTENTIAL_MATCH",
    )
    assert p["title"] == "🚨 CRITICAL CVE Detected — CVE-2026-50005"
    assert "Technology: OpenJDK | CVSS: 9.8 | Classification: POTENTIAL_MATCH." in p["body"]
    assert p["url"] == "/?section=alerts&alert=ALT-PUSH01"
    assert p["is_test"] is False


# ---------------------------------------------------------------------------
# 2. Static Simulation Tests (Telegram & Browser Push)
# ---------------------------------------------------------------------------

def test_static_simulations_success_failure_and_zero_fake_cves(client, auth_headers, db_session, monkeypatch):
    monkeypatch.setenv("BROWSER_PUSH_ENABLED", "true")
    monkeypatch.setenv("VAPID_PUBLIC_KEY", "BPublicTestKeyExample123456")
    monkeypatch.setenv("VAPID_PRIVATE_KEY", "PrivateTestKeyExample123456")
    get_settings.cache_clear()

    try:
        rec = TelegramRecipient(
            full_name="Sim Tester",
            role_title="Admin",
            telegram_chat_id="123456789",
            status="APPROVED",
            is_active=True,
        )
        db_session.add(rec)
        db_session.flush()

        sub = BrowserPushSubscription(
            user_id=1,
            endpoint="https://fcm.googleapis.com/fcm/send/sim-test-sub",
            endpoint_hash="sim-test-sub-hash",
            p256dh_key="BTestP256dhKeyValue123456",
            auth_key="TestAuthKey12",
            device_label="Sim Chrome",
            status="ACTIVE",
            is_active=True,
        )
        db_session.add(sub)
        db_session.commit()

        before_cves = db_session.query(CVE).count()
        before_matches = db_session.query(TechnologyCVEMatch).count()
        before_alerts = db_session.query(Alert).count()

        # 2a. Successful Telegram static simulation
        captured_tg = []

        def tg_ok(request: httpx.Request) -> httpx.Response:
            captured_tg.append(json.loads(request.content.decode("utf-8"))["text"])
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 7771}})

        tg_ok_client = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(tg_ok))
        app.dependency_overrides[get_telegram_client] = lambda: tg_ok_client
        try:
            r1 = client.post("/api/v1/telegram/send-test", json={"recipient_id": rec.id}, headers=auth_headers["admin"])
        finally:
            app.dependency_overrides.pop(get_telegram_client, None)

        assert r1.status_code == 200
        assert r1.json()["is_test"] is True
        assert r1.json()["notification_type"] == "TEST_ALERT"
        assert r1.json()["status"] == "ACCEPTED"
        assert "STATIC SIMULATION" in captured_tg[0]
        assert "No actual vulnerability was detected." in captured_tg[0]

        # 2b. Failed Telegram static simulation
        def tg_fail(request: httpx.Request) -> httpx.Response:
            return httpx.Response(400, json={"ok": False, "error_code": 400, "description": "Bad Request: chat not found"})

        tg_fail_client = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(tg_fail))
        app.dependency_overrides[get_telegram_client] = lambda: tg_fail_client
        try:
            r2 = client.post("/api/v1/telegram/send-test", json={"recipient_id": rec.id}, headers=auth_headers["admin"])
        finally:
            app.dependency_overrides.pop(get_telegram_client, None)

        assert r2.status_code == 200
        assert r2.json()["status"] == "FAILED"
        assert r2.json()["is_test"] is True

        # 2c. Successful Browser Push static simulation
        captured_push = []
        wp_ok = WebPushClient(
            enabled=True,
            vapid_public_key="BPub",
            vapid_private_key="BPriv",
            sender_fn=lambda **kw: captured_push.append(json.loads(kw["data"])),
        )
        app.dependency_overrides[get_push_client] = lambda: wp_ok
        try:
            p1 = client.post("/api/v1/push/test", json={"subscription_id": sub.id}, headers=auth_headers["admin"])
        finally:
            app.dependency_overrides.pop(get_push_client, None)

        assert p1.status_code == 200
        assert p1.json()["is_test"] is True
        assert p1.json()["notification_type"] == "TEST_ALERT"
        assert p1.json()["status"] == "ACCEPTED"
        assert captured_push[0]["is_test"] is True
        assert "STATIC SIMULATION" in captured_push[0]["body"]

        # 2d. Failed Browser Push static simulation (HTTP 403)
        class FakeErrResp:
            status_code = 403

        wp_fail = WebPushClient(
            enabled=True,
            vapid_public_key="BPub",
            vapid_private_key="BPriv",
            sender_fn=lambda **kw: (_ for _ in ()).throw(WebPushException("Forbidden", response=FakeErrResp())),
            max_retries=1,
        )
        app.dependency_overrides[get_push_client] = lambda: wp_fail
        try:
            p2 = client.post("/api/v1/push/test", json={"subscription_id": sub.id}, headers=auth_headers["admin"])
        finally:
            app.dependency_overrides.pop(get_push_client, None)

        assert p2.status_code == 200
        assert p2.json()["status"] == "FAILED"

        # 2e. Confirm zero fake CVEs, matches, or alerts were added; history marks all 4 as is_test=True
        assert db_session.query(CVE).count() == before_cves
        assert db_session.query(TechnologyCVEMatch).count() == before_matches
        assert db_session.query(Alert).count() == before_alerts

        deliveries = db_session.scalars(select(NotificationDelivery)).all()
        assert len(deliveries) == 4
        assert all(d.is_test is True for d in deliveries)
        assert all(d.initiated_by == "test_admin" for d in deliveries)

        hist_resp = client.get("/api/v1/notifications/history", headers=auth_headers["admin"])
        assert hist_resp.status_code == 200
        assert all(item["notification_type"] == "TEST_ALERT" for item in hist_resp.json()["items"])
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 3. Telegram 90-Day Linking & Token Security Tests
# ---------------------------------------------------------------------------

def test_90_day_link_token_lifecycle_revocation_and_legacy_15m_safety(client, auth_headers, db_session):
    settings = get_settings()
    assert settings.TELEGRAM_LINK_TOKEN_TTL_DAYS == 90
    # Must NOT alter JWT session lifetime
    assert settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES == 480

    # Create new token -> expires in ~90 days
    res = client.post("/api/v1/telegram/link-token", headers=auth_headers["analyst"])
    assert res.status_code == 200
    body = res.json()
    assert body["ttl_days"] == 90
    exp = datetime.fromisoformat(body["expires_at"])
    delta_days = (exp - datetime.now(timezone.utc)).total_seconds() / 86400.0
    assert 89.9 <= delta_days <= 90.1

    # Unintended account (auditor) CANNOT consume analyst's token
    wrong_user = client.post(
        "/api/v1/telegram/register",
        json={"link_token": body["link_token"], "telegram_chat_id": "999111222"},
        headers=auth_headers["auditor"],
    )
    assert wrong_user.status_code == 403

    # Token revoked by admin MUST fail registration
    tok_id = body["token_id"]
    rev = client.post(f"/api/v1/telegram/link-tokens/{tok_id}/revoke", headers=auth_headers["admin"])
    assert rev.status_code == 200
    assert rev.json()["status"] == "REVOKED"

    after_revoke = client.post(
        "/api/v1/telegram/register",
        json={"link_token": body["link_token"], "telegram_chat_id": "999111222"},
        headers=auth_headers["analyst"],
    )
    assert after_revoke.status_code == 400
    assert "revoked" in after_revoke.json()["detail"].lower()

    # Valid before 90-day expiry (e.g., expires in 1 day remaining -> still valid) & single-use
    res2 = client.post("/api/v1/telegram/link-token", headers=auth_headers["analyst"]).json()
    tok_row2 = db_session.get(TelegramLinkToken, res2["token_id"])
    tok_row2.expires_at = datetime.now(timezone.utc) + timedelta(days=1)
    db_session.commit()

    reg_ok = client.post(
        "/api/v1/telegram/register",
        json={"link_token": res2["link_token"], "telegram_chat_id": "999111333"},
        headers=auth_headers["analyst"],
    )
    assert reg_ok.status_code == 201

    # Single-use: reuse must fail
    reuse = client.post(
        "/api/v1/telegram/register",
        json={"link_token": res2["link_token"], "telegram_chat_id": "999111444"},
        headers=auth_headers["analyst"],
    )
    assert reuse.status_code == 400

    # Expired 90-day token rejected
    res3 = client.post("/api/v1/telegram/link-token", headers=auth_headers["analyst"]).json()
    tok_row3 = db_session.get(TelegramLinkToken, res3["token_id"])
    tok_row3.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()
    expired_resp = client.post(
        "/api/v1/telegram/register",
        json={"link_token": res3["link_token"], "telegram_chat_id": "999111555"},
        headers=auth_headers["analyst"],
    )
    assert expired_resp.status_code == 400
    assert "expired" in expired_resp.json()["detail"].lower()

    # Existing legacy 15-minute token is NOT extended to 90 days; respects its original 15-min expiry
    legacy_raw = "LINK_legacy15mTokenCheck"
    legacy = TelegramLinkToken(
        user_id=2,
        username="test_analyst",
        token_hash=hash_link_token(legacy_raw),
        token_prefix="LINK_legac",
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=5),
    )
    db_session.add(legacy)
    db_session.commit()
    legacy_resp = client.post(
        "/api/v1/telegram/register",
        json={"link_token": legacy_raw, "telegram_chat_id": "999111666"},
        headers=auth_headers["analyst"],
    )
    assert legacy_resp.status_code == 400


def test_config_ttl_days_override_does_not_affect_session():
    s = Settings(TELEGRAM_LINK_TOKEN_TTL_DAYS=90, JWT_ACCESS_TOKEN_EXPIRE_MINUTES=480)
    assert s.TELEGRAM_LINK_TOKEN_TTL_DAYS == 90
    assert s.JWT_ACCESS_TOKEN_EXPIRE_MINUTES == 480

