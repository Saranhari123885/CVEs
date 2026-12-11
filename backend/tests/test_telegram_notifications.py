"""Comprehensive automated tests for Official Telegram Bot API Notifications (20 scenarios)."""

import json
import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.collectors.base import NormalizedAffectedProduct, NormalizedCVE, upsert_normalized_cve
from app.core.config import Settings
from app.core.logging_config import RedactingFilter
from app.main import app
from app.matching.engine import run_matching_engine
from app.models.alerts import Alert, AlertDelivery, SecurityRecipient
from app.models.system import ApplicationSetting
from app.models.telegram import NotificationDelivery, TelegramLinkToken, TelegramRecipient
from app.notifications.alert_service import process_alerts_and_notifications
from app.notifications.whatsapp import WhatsAppCloudClient, hash_phone_number, mask_phone_number
from app.risk.engine import run_risk_prioritization
from app.services.inventory_importer import import_inventory_bytes
from app.services.telegram_service import (
    TelegramBotClient,
    format_telegram_cve_alert,
    hash_link_token,
    mask_chat_id,
    retry_pending_telegram_deliveries,
    sanitize_telegram_error,
)
from app.api.routes.telegram import get_telegram_client


FAKE_BOT_TOKEN = "999888777:AAFakeUnitTestBotToken_DoNotUseRealSecrets00"


def _seed_cve_and_match(
    db_session,
    *,
    cve_id: str = "CVE-2099-9001",
    package_name: str = "openssl",
    severity: str = "CRITICAL",
    cvss_score: float = 9.8,
    is_kev: bool = True,
):
    import_inventory_bytes(db_session, f"{package_name} 3.0.10\n".encode("utf-8"), "inv.txt")
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id=cve_id,
            title=f"[TEST FIXTURE] {package_name} critical vulnerability <script>&alert</script>",
            description="Test CVE advisory used exclusively inside unit tests.",
            primary_source_name="NVD",
            cvss_score=cvss_score,
            severity=severity,
            is_kev=is_kev,
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor=package_name,
                    product=package_name,
                    package_name=package_name,
                    ecosystem="CPE",
                    version_end_excluding="3.0.15",
                )
            ],
        ),
    )
    db_session.commit()
    run_matching_engine(db_session)
    run_risk_prioritization(db_session)
    db_session.commit()


def _create_telegram_recipient(
    db_session,
    *,
    chat_id: str = "100200300",
    full_name: str = "Alice SecOps",
    status: str = "APPROVED",
    is_active: bool = True,
    min_priority: str = "P3",
) -> TelegramRecipient:
    rec = TelegramRecipient(
        full_name=full_name,
        role_title="Security Analyst",
        telegram_chat_id=chat_id,
        status=status,
        is_active=is_active,
        min_priority=min_priority,
        approved_by="test_admin" if status == "APPROVED" else None,
    )
    db_session.add(rec)
    db_session.commit()
    return rec


# 1. Valid Telegram configuration loading
def test_01_valid_telegram_configuration_loading():
    s = Settings(
        TELEGRAM_ENABLED=True,
        TELEGRAM_BOT_TOKEN=FAKE_BOT_TOKEN,
        TELEGRAM_PARSE_MODE="html",
        TELEGRAM_MAX_RETRIES=4,
    )
    assert s.TELEGRAM_ENABLED is True
    assert s.TELEGRAM_PARSE_MODE == "HTML"
    assert s.TELEGRAM_MAX_RETRIES == 4
    assert s.telegram_readiness_issues() == []
    s.validate_telegram_startup()


# 2. Missing bot token failure handling
def test_02_missing_bot_token_failure_handling():
    s = Settings(TELEGRAM_ENABLED=True, TELEGRAM_BOT_TOKEN="")
    assert "TELEGRAM_BOT_TOKEN is missing" in s.telegram_readiness_issues()
    with pytest.raises(RuntimeError, match="TELEGRAM STARTUP ERROR"):
        s.validate_telegram_startup()

    tg = TelegramBotClient(enabled=True, bot_token="")
    conn = tg.get_me()
    assert conn.ok is False
    assert "TELEGRAM_BOT_TOKEN" in (conn.error_message or "")

    send_res = tg.send_message("123456789", "hello")
    assert send_res.success is False
    assert send_res.delivery_status == "FAILED"
    assert send_res.retryable is False


# 3. getMe bot connectivity test
def test_03_get_me_bot_connectivity():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == f"/bot{FAKE_BOT_TOKEN}/getMe"
        return httpx.Response(
            200,
            json={
                "ok": True,
                "result": {"id": 999888777, "is_bot": True, "first_name": "CVE Watch Bot", "username": "cve_watch_bot"},
            },
        )

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    res = tg.get_me()
    assert res.ok is True
    assert res.bot_username == "cve_watch_bot"
    assert res.bot_id == 999888777


# 4. Valid sendMessage request and response handling
def test_04_valid_send_message_request_and_response():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 4242, "chat": {"id": 100200300}}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    msg = format_telegram_cve_alert(
        alert_uid="ALT-ABCD1234",
        cve_id="CVE-2099-0001",
        package_name="nginx",
        severity="CRITICAL",
        cvss_score=9.8,
        is_kev=True,
        match_classification="CONFIRMED_AFFECTED",
        priority_level="P1",
        short_summary="Buffer overflow <tag>&bad",
        recommended_action="Upgrade nginx",
        dashboard_url="https://cve-watch.internal",
    )
    assert "&lt;tag&gt;&amp;bad" in msg
    assert len(msg) <= 4096

    res = tg.send_message("100200300", msg)
    assert captured["path"] == f"/bot{FAKE_BOT_TOKEN}/sendMessage"
    assert captured["body"]["chat_id"] == "100200300"
    assert captured["body"]["parse_mode"] == "HTML"
    assert res.success is True
    assert res.delivery_status == "ACCEPTED"
    assert res.provider_message_id == "4242"


# 5. Invalid bot token handling
def test_05_invalid_bot_token_handling():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"ok": False, "error_code": 401, "description": f"Unauthorized for {FAKE_BOT_TOKEN}"})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, max_retries=3, transport=httpx.MockTransport(handler))
    res = tg.send_message("100200300", "test alert")
    assert res.success is False
    assert res.delivery_status == "FAILED"
    assert res.retryable is False
    assert res.attempts == 1
    assert FAKE_BOT_TOKEN not in (res.error_message or "")


# 6. Invalid chat ID handling
def test_06_invalid_chat_id_handling():
    tg_syntax = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN)
    bad = tg_syntax.send_message("not-a-chat-id", "test")
    assert bad.success is False
    assert bad.delivery_status == "FAILED"
    assert "Invalid Telegram chat_id format" in (bad.error_message or "")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"ok": False, "error_code": 400, "description": "Bad Request: chat not found"})

    tg_api = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    res = tg_api.send_message("999999999", "test")
    assert res.success is False
    assert res.delivery_status == "FAILED"
    assert res.retryable is False
    assert "chat not found" in (res.error_message or "").lower()


# 7. User has not started bot or blocked bot handling
def test_07_user_not_started_or_blocked_bot():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={"ok": False, "error_code": 403, "description": "Forbidden: bot was blocked by the user"},
        )

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    res = tg.send_message("100200300", "hello")
    assert res.success is False
    assert res.delivery_status == "FAILED"
    assert res.retryable is False
    assert "/start" in (res.error_message or "")


# 8. Unapproved recipient blocked from receiving alerts
def test_08_unapproved_recipient_blocked(db_session, client, auth_headers):
    _seed_cve_and_match(db_session, cve_id="CVE-2099-9008")
    pending_rec = _create_telegram_recipient(db_session, chat_id="111222333", status="PENDING", is_active=True)
    rejected_rec = _create_telegram_recipient(db_session, chat_id="111222444", status="REJECTED", is_active=False)

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    stats = process_alerts_and_notifications(db_session, telegram_client=tg)
    db_session.commit()

    assert stats["telegram_sent"] == 0
    assert len(calls) == 0

    app.dependency_overrides[get_telegram_client] = lambda: tg
    try:
        resp_p = client.post("/api/v1/telegram/send-test", json={"recipient_id": pending_rec.id}, headers=auth_headers["admin"])
        resp_r = client.post("/api/v1/telegram/send-test", json={"recipient_id": rejected_rec.id}, headers=auth_headers["admin"])
    finally:
        app.dependency_overrides.pop(get_telegram_client, None)

    assert resp_p.status_code == 400
    assert resp_r.status_code == 400
    assert len(calls) == 0


# 9. Recipient approval workflow
def test_09_recipient_approval_workflow(client, auth_headers, db_session):
    tok_resp = client.post("/api/v1/telegram/link-token", headers=auth_headers["analyst"])
    assert tok_resp.status_code == 200
    raw_token = tok_resp.json()["link_token"]

    reg_resp = client.post(
        "/api/v1/telegram/register",
        json={"link_token": raw_token, "telegram_chat_id": "555666777", "full_name": "Analyst One"},
        headers=auth_headers["analyst"],
    )
    assert reg_resp.status_code == 201
    data = reg_resp.json()
    assert data["status"] == "PENDING"
    assert data["masked_chat_id"] == "***6777"
    assert "telegram_chat_id" not in data

    # Reusing single-use token must fail
    reuse = client.post(
        "/api/v1/telegram/register",
        json={"link_token": raw_token, "telegram_chat_id": "555666888"},
        headers=auth_headers["analyst"],
    )
    assert reuse.status_code == 400

    # Admin approves
    app_resp = client.post(f"/api/v1/telegram/recipients/{data['id']}/approve", headers=auth_headers["admin"])
    assert app_resp.status_code == 200
    assert app_resp.json()["status"] == "APPROVED"
    assert app_resp.json()["is_active"] is True
    assert app_resp.json()["approved_by"] == "test_admin"


# 10. Recipient disabling/revocation workflow
def test_10_recipient_disable_and_revoke_workflow(client, auth_headers, db_session):
    rec = _create_telegram_recipient(db_session, chat_id="444333222", status="APPROVED", is_active=True)

    dis = client.post(f"/api/v1/telegram/recipients/{rec.id}/disable", headers=auth_headers["admin"])
    assert dis.status_code == 200
    assert dis.json()["status"] == "DISABLED"
    assert dis.json()["is_active"] is False

    # Disabled recipient cannot receive test notification
    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN)
    app.dependency_overrides[get_telegram_client] = lambda: tg
    try:
        test_res = client.post("/api/v1/telegram/send-test", json={"recipient_id": rec.id}, headers=auth_headers["admin"])
    finally:
        app.dependency_overrides.pop(get_telegram_client, None)
    assert test_res.status_code == 400

    # Admin can re-enable and then revoke
    en = client.post(f"/api/v1/telegram/recipients/{rec.id}/enable", headers=auth_headers["admin"])
    assert en.status_code == 200
    assert en.json()["status"] == "APPROVED"
    assert en.json()["is_active"] is True

    rev = client.post(f"/api/v1/telegram/recipients/{rec.id}/revoke", headers=auth_headers["admin"])
    assert rev.status_code == 200
    assert rev.json()["status"] == "DISABLED"
    assert rev.json()["is_active"] is False


# 11. Duplicate alert prevention
def test_11_duplicate_alert_prevention(db_session):
    _seed_cve_and_match(db_session, cve_id="CVE-2099-9011")
    _create_telegram_recipient(db_session, chat_id="101010101", status="APPROVED", is_active=True)
    send_calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        send_calls.append(request)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 100 + len(send_calls)}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    res1 = process_alerts_and_notifications(db_session, telegram_client=tg)
    db_session.commit()
    res2 = process_alerts_and_notifications(db_session, telegram_client=tg)
    db_session.commit()

    assert res1["telegram_sent"] == 1
    assert res2["alerts_created"] == 0
    assert res2["telegram_sent"] == 0
    assert len(send_calls) == 1
    assert db_session.query(NotificationDelivery).filter_by(channel="TELEGRAM").count() == 1


# 12. Severity-based alert filtering
def test_12_severity_based_alert_filtering(db_session):
    _seed_cve_and_match(db_session, cve_id="CVE-2099-9012", severity="MEDIUM", cvss_score=5.5, is_kev=False)
    _create_telegram_recipient(db_session, chat_id="202020202", status="APPROVED", is_active=True, min_priority="P4")

    send_calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        send_calls.append(request)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 777}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    res = process_alerts_and_notifications(db_session, telegram_client=tg)
    db_session.commit()

    assert res["alerts_created"] == 1
    assert res["telegram_sent"] == 0  # MEDIUM disabled by default policy
    assert len(send_calls) == 0


# 13. Rate-limit (HTTP 429) handling
def test_13_rate_limit_429_handling():
    attempts = {"count": 0}
    slept = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(
                429,
                json={"ok": False, "error_code": 429, "description": "Too Many Requests", "parameters": {"retry_after": 2}},
            )
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 888}})

    tg = TelegramBotClient(
        enabled=True,
        bot_token=FAKE_BOT_TOKEN,
        max_retries=3,
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda sec: slept.append(sec),
    )
    res = tg.send_message("100200300", "rate limit test")
    assert slept == [2.0]
    assert res.success is True
    assert res.delivery_status == "ACCEPTED"
    assert res.attempts == 2


# 14. Network timeout handling
def test_14_network_timeout_handling():
    slept = []

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Simulated read timeout")

    tg = TelegramBotClient(
        enabled=True,
        bot_token=FAKE_BOT_TOKEN,
        max_retries=3,
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda sec: slept.append(sec),
    )
    res = tg.send_message("100200300", "timeout test")
    assert res.success is False
    assert res.delivery_status == "RETRY_PENDING"
    assert res.retryable is True
    assert res.attempts == 3
    assert len(slept) == 2


# 15. Retry logic
def test_15_retry_logic(db_session):
    _create_telegram_recipient(db_session, chat_id="303030303", status="APPROVED", is_active=True)
    rec = db_session.scalar(select(TelegramRecipient).where(TelegramRecipient.telegram_chat_id == "303030303"))

    delivery = NotificationDelivery(
        recipient_id=rec.id,
        channel="TELEGRAM",
        cve_id="CVE-2099-9015",
        severity_label="P1 (CRITICAL)",
        status="RETRY_PENDING",
        attempt_count=2,
        next_retry_at=datetime.now(timezone.utc) - timedelta(seconds=10),
        rendered_message="<b>Retry Test</b>",
        error_message="Simulated timeout",
        status_history=[{"status": "RETRY_PENDING", "at": datetime.now(timezone.utc).isoformat()}],
    )
    db_session.add(delivery)
    db_session.commit()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 9191}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    stats = retry_pending_telegram_deliveries(db_session, client=tg)
    db_session.commit()

    assert stats["retried"] == 1
    assert stats["accepted"] == 1
    db_session.refresh(delivery)
    assert delivery.status == "ACCEPTED"
    assert delivery.provider_message_id == "9191"
    assert delivery.attempt_count == 3


# 16. Independent failure handling across multiple recipients
def test_16_independent_failure_across_recipients(db_session):
    _seed_cve_and_match(db_session, cve_id="CVE-2099-9016")
    _create_telegram_recipient(db_session, chat_id="100000001", full_name="Blocked User", status="APPROVED", is_active=True)
    _create_telegram_recipient(db_session, chat_id="100000002", full_name="Valid User", status="APPROVED", is_active=True)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["chat_id"] == "100000001":
            return httpx.Response(403, json={"ok": False, "error_code": 403, "description": "Forbidden: bot was blocked by the user"})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 555}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    stats = process_alerts_and_notifications(db_session, telegram_client=tg)
    db_session.commit()

    assert stats["telegram_failed"] == 1
    assert stats["telegram_sent"] == 1
    deliveries = db_session.scalars(select(NotificationDelivery)).all()
    assert sorted(d.status for d in deliveries) == ["ACCEPTED", "FAILED"]


# 17. Admin-only endpoint protection
def test_17_admin_only_endpoint_protection(client, auth_headers):
    for role_key in ("analyst", "auditor"):
        h = auth_headers[role_key]
        assert client.post("/api/v1/telegram/test-connection", headers=h).status_code == 403
        assert client.get("/api/v1/telegram/recipients", headers=h).status_code == 403
        assert client.post("/api/v1/telegram/recipients/1/approve", headers=h).status_code == 403
        assert client.post("/api/v1/telegram/send-test", json={"recipient_id": 1}, headers=h).status_code == 403
        assert client.put("/api/v1/telegram/policy", json={"CRITICAL": True}, headers=h).status_code == 403
        assert client.post("/api/v1/telegram/retry-failed", headers=h).status_code == 403
        assert client.post("/api/v1/alerts/ALT-NONE/send-telegram", headers=h).status_code == 403


# 18. Bot token redaction in logs and error messages
def test_18_bot_token_redaction_in_logs_and_errors(client, auth_headers, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", FAKE_BOT_TOKEN)
    sanitized = sanitize_telegram_error(
        f"POST https://api.telegram.org/bot{FAKE_BOT_TOKEN}/sendMessage failed with {FAKE_BOT_TOKEN}",
        bot_token=FAKE_BOT_TOKEN,
    )
    assert FAKE_BOT_TOKEN not in sanitized

    flt = RedactingFilter()
    rec = logging.LogRecord("test", logging.ERROR, __file__, 1, f"Calling https://api.telegram.org/bot{FAKE_BOT_TOKEN}/getMe", (), None)
    flt.filter(rec)
    assert FAKE_BOT_TOKEN not in rec.msg
    assert "[REDACTED]" in rec.msg

    status_resp = client.get("/api/v1/telegram/status", headers=auth_headers["admin"])
    assert status_resp.status_code == 200
    assert FAKE_BOT_TOKEN not in json.dumps(status_resp.json())


# 19. Compatibility with existing CVE matching and alert engine
def test_19_compatibility_with_cve_matching_and_alert_engine(db_session):
    _seed_cve_and_match(db_session, cve_id="CVE-2099-9019", severity="HIGH", cvss_score=8.1, is_kev=False)
    _create_telegram_recipient(db_session, chat_id="606060606", status="APPROVED", is_active=True)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 606}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    stats = process_alerts_and_notifications(db_session, telegram_client=tg)
    db_session.commit()

    assert stats["alerts_created"] == 1
    assert stats["telegram_sent"] == 1
    alert = db_session.scalar(select(Alert).where(Alert.cve_id == "CVE-2099-9019"))
    assert alert is not None
    delivery = db_session.scalar(select(NotificationDelivery).where(NotificationDelivery.alert_id == alert.id))
    assert delivery.status == "ACCEPTED"
    assert "CVE-2099-9019" in delivery.rendered_message
    assert "openssl" in delivery.rendered_message.lower()


# 20. Compatibility with existing WhatsApp notification system
def test_20_compatibility_with_whatsapp_notifications(db_session):
    _seed_cve_and_match(db_session, cve_id="CVE-2099-9020", severity="CRITICAL", cvss_score=9.5, is_kev=True)
    phone = "+15559990001"
    db_session.add(
        SecurityRecipient(
            full_name="WA SOC",
            role_title="SOC",
            whatsapp_number_masked=mask_phone_number(phone),
            whatsapp_number_hash=hash_phone_number(phone),
            whatsapp_number_e164=phone,
            min_priority="P2",
            is_allowlisted=True,
        )
    )
    _create_telegram_recipient(db_session, chat_id="707070707", status="APPROVED", is_active=True)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 707}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(handler))
    stats = process_alerts_and_notifications(db_session, telegram_client=tg)
    db_session.commit()

    assert stats["alerts_created"] == 1
    assert stats["telegram_sent"] == 1
    assert db_session.query(AlertDelivery).count() == 1
    assert db_session.query(NotificationDelivery).filter_by(channel="TELEGRAM").count() == 1

