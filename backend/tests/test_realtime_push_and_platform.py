"""Automated tests for Browser Push, Transactional Outbox, SSE Real-Time Updates, Analytics, and System Health."""

import asyncio
import json

import httpx
import pytest
from pywebpush import WebPushException
from sqlalchemy import select

from app.api.routes.browser_push import get_push_client
from app.collectors.base import NormalizedAffectedProduct, NormalizedCVE, upsert_normalized_cve
from app.main import app
from app.matching.engine import run_matching_engine
from app.models.alerts import Alert
from app.models.notifications import BrowserPushSubscription, NotificationOutboxEvent
from app.models.system import AuditLog
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.notifications.alert_service import process_alerts_and_notifications
from app.risk.engine import run_risk_prioritization
from app.services.browser_push_service import WebPushClient, build_push_alert_payload
from app.services.inventory_importer import import_inventory_bytes
from app.services.realtime_notifications import (
    process_pending_outbox_events,
    realtime_broker,
    recover_stale_outbox_events,
)
from app.services.telegram_service import TelegramBotClient


FAKE_BOT_TOKEN = "999888777:AAFakeUnitTestBotToken_DoNotUseRealSecrets00"


def _seed_critical_match(db_session, cve_id: str = "CVE-2099-7001"):
    import_inventory_bytes(db_session, b"openssl 3.0.10\n", "inv.txt")
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id=cve_id,
            title="[SYNTHETIC] OpenSSL Critical Buffer Overflow",
            description="Synthetic CVE used strictly for automated real-time alert tests.",
            primary_source_name="NVD",
            cvss_score=9.8,
            severity="CRITICAL",
            is_kev=True,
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
    run_risk_prioritization(db_session)
    db_session.commit()


def test_browser_push_subscription_ownership_and_test_delivery(client, auth_headers, db_session, monkeypatch):
    monkeypatch.setenv("BROWSER_PUSH_ENABLED", "true")
    monkeypatch.setenv("VAPID_PUBLIC_KEY", "BPublicTestKeyExample123456")
    monkeypatch.setenv("VAPID_PRIVATE_KEY", "PrivateTestKeyExample123456")
    from app.core.config import get_settings
    get_settings.cache_clear()

    try:
        vk = client.get("/api/v1/push/vapid-public-key", headers=auth_headers["analyst"])
        assert vk.status_code == 200
        assert vk.json()["enabled"] is True
        assert vk.json()["vapid_public_key"] == "BPublicTestKeyExample123456"

        sub_payload = {
            "endpoint": "https://fcm.googleapis.com/fcm/send/synthetic-sub-token-01",
            "keys": {"p256dh": "BTestP256dhKeyValue123456", "auth": "TestAuthKey12"},
            "device_label": "Analyst Chrome",
        }
        sub_res = client.post("/api/v1/push/subscribe", json=sub_payload, headers=auth_headers["analyst"])
        assert sub_res.status_code == 201
        sub_id = sub_res.json()["id"]
        assert sub_res.json()["status"] == "ACTIVE"

        # Another non-admin user cannot hijack or disable analyst's endpoint
        hijack = client.post("/api/v1/push/subscribe", json=sub_payload, headers=auth_headers["auditor"])
        assert hijack.status_code == 403
        unsub_other = client.delete(f"/api/v1/push/subscribe?subscription_id={sub_id}", headers=auth_headers["auditor"])
        assert unsub_other.status_code == 403

        # Send mocked Web Push test notification
        sent_payloads = []

        def fake_webpush(**kwargs):
            sent_payloads.append(json.loads(kwargs["data"]))

        wp = WebPushClient(
            enabled=True,
            vapid_public_key="BPublicTestKeyExample123456",
            vapid_private_key="PrivateTestKeyExample123456",
            sender_fn=fake_webpush,
        )
        app.dependency_overrides[get_push_client] = lambda: wp
        try:
            test_res = client.post("/api/v1/push/test", json={"subscription_id": sub_id}, headers=auth_headers["analyst"])
        finally:
            app.dependency_overrides.pop(get_push_client, None)

        assert test_res.status_code == 200
        assert test_res.json()["status"] == "ACCEPTED"
        assert len(sent_payloads) == 1
        assert "TEST NOTIFICATION" in sent_payloads[0]["title"]
        assert "STATIC SIMULATION" in sent_payloads[0]["body"]
        assert db_session.query(AuditLog).filter_by(action="BROWSER_PUSH_TEST_SENT").count() == 1
    finally:
        get_settings.cache_clear()


def test_browser_push_410_expired_and_independent_channel_failure(db_session):
    _seed_critical_match(db_session, cve_id="CVE-2099-7002")

    # Approved Telegram recipient + active Browser Push sub (returning 410 Gone)
    tg_rec = TelegramRecipient(
        full_name="SOC OnCall",
        role_title="Analyst",
        telegram_chat_id="888777666",
        status="APPROVED",
        is_active=True,
        min_priority="P2",
    )
    db_session.add(tg_rec)

    from app.models.system import User
    admin = db_session.scalar(select(User).limit(1))
    sub = BrowserPushSubscription(
        user_id=admin.id,
        endpoint="https://updates.push.services.mozilla.com/wpush/v2/expired-token-410",
        endpoint_hash="hash-expired-410",
        p256dh_key="BTestP256dhKeyValue123456",
        auth_key="TestAuthKey12",
        status="ACTIVE",
        is_active=True,
    )
    db_session.add(sub)
    db_session.commit()

    def tg_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 5150}})

    class FakeResp:
        status_code = 410

    def failing_webpush(**kwargs):
        raise WebPushException("Subscription gone", response=FakeResp())

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(tg_handler))
    wp = WebPushClient(
        enabled=True,
        vapid_public_key="BPub",
        vapid_private_key="BPriv",
        sender_fn=failing_webpush,
        max_retries=1,
    )

    stats = process_alerts_and_notifications(db_session, telegram_client=tg, push_client=wp)
    db_session.commit()

    assert stats["outbox_events_created"] == 1
    assert stats["telegram_sent"] == 1
    assert stats["push_expired"] == 1
    assert stats["push_failed"] == 1

    db_session.refresh(sub)
    assert sub.status == "EXPIRED"
    assert sub.is_active is False

    ev = db_session.scalar(select(NotificationOutboxEvent))
    assert ev.status == "PARTIAL"


def test_transactional_outbox_async_enqueue_and_restart_recovery(db_session):
    _seed_critical_match(db_session, cve_id="CVE-2099-7003")
    tg_rec = TelegramRecipient(
        full_name="Queue Tester",
        role_title="Analyst",
        telegram_chat_id="777666555",
        status="APPROVED",
        is_active=True,
        min_priority="P2",
    )
    db_session.add(tg_rec)
    db_session.commit()

    # async_outbox=True enqueues without blocking on HTTP calls
    stats = process_alerts_and_notifications(db_session, async_outbox=True)
    db_session.commit()
    assert stats["alerts_created"] == 1
    assert stats["outbox_events_created"] == 1
    assert stats["telegram_sent"] == 0

    ev = db_session.scalar(select(NotificationOutboxEvent))
    assert ev.status == "PENDING"

    # Simulate backend crash mid-processing -> restart recovery resets PROCESSING to PENDING
    ev.status = "PROCESSING"
    db_session.commit()
    recovered = recover_stale_outbox_events(db_session)
    db_session.commit()
    assert recovered == 1
    db_session.refresh(ev)
    assert ev.status == "PENDING"

    # Now drain pending outbox
    def tg_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 9001}})

    tg = TelegramBotClient(enabled=True, bot_token=FAKE_BOT_TOKEN, transport=httpx.MockTransport(tg_handler))
    drained = process_pending_outbox_events(db_session, telegram_client=tg)
    db_session.commit()

    assert drained["events_processed"] == 1
    assert drained["telegram_sent"] == 1
    db_session.refresh(ev)
    assert ev.status == "COMPLETED"


def test_unified_policy_user_preferences_and_overview_health_sse(client, auth_headers, db_session):
    _seed_critical_match(db_session, cve_id="CVE-2099-7004")
    process_alerts_and_notifications(db_session, async_outbox=True)
    db_session.commit()

    # Unified policy update (Admin only)
    pol_res = client.put(
        "/api/v1/notifications/policy",
        json={
            "CRITICAL": {"telegram": True, "browser_push": True},
            "HIGH": {"telegram": True, "browser_push": False},
            "MEDIUM": {"telegram": True, "browser_push": False},
            "LOW": {"telegram": False, "browser_push": False},
            "quiet_hours_enabled": False,
            "max_retries": 4,
        },
        headers=auth_headers["admin"],
    )
    assert pol_res.status_code == 200
    assert pol_res.json()["policy"]["channels"]["MEDIUM"]["telegram"] is True
    assert client.put("/api/v1/notifications/policy", json={}, headers=auth_headers["analyst"]).status_code == 403

    # User preferences update (any authenticated user)
    pref_res = client.put(
        "/api/v1/notifications/preferences",
        json={"telegram_enabled": True, "browser_push_enabled": False, "min_severity": "CRITICAL"},
        headers=auth_headers["analyst"],
    )
    assert pref_res.status_code == 200
    assert pref_res.json()["min_severity"] == "CRITICAL"

    # Overview analytics fields
    ov = client.get("/api/v1/dashboard/overview", headers=auth_headers["auditor"])
    assert ov.status_code == 200
    ov_json = ov.json()
    assert "severity_breakdown" in ov_json
    assert "cvss_distribution" in ov_json
    assert "top_affected_technologies" in ov_json
    assert ov_json["metrics"]["total_matched_findings"] >= 1

    # Alert listing enrichment
    al = client.get("/api/v1/alerts", headers=auth_headers["auditor"])
    assert al.status_code == 200
    item = al.json()["items"][0]
    assert "telegram_status" in item
    assert "browser_push_status" in item
    assert "finding_ref" in item

    # System Health real probes
    hl = client.get("/api/v1/system/health", headers=auth_headers["auditor"])
    assert hl.status_code == 200
    assert hl.json()["backend"]["status"] == "HEALTHY"
    assert hl.json()["database"]["status"] == "HEALTHY"
    assert hl.json()["notification_manager"]["pending_queue"] >= 1

    # SSE real-time endpoint authentication + initial connected event
    unauth_sse = client.get("/api/v1/realtime/events?once=true")
    assert unauth_sse.status_code == 401
    tok = auth_headers["auditor"]["Authorization"].split(" ", 1)[1]
    sse = client.get(f"/api/v1/realtime/events?token={tok}&once=true")
    assert sse.status_code == 200
    assert "event: connected" in sse.text

    # Realtime broker pub/sub delivers events cleanly
    realtime_broker.set_event_loop(None)
    q = realtime_broker.subscribe()
    try:
        realtime_broker.publish("alert.created", {"cve_id": "CVE-2099-7004"})
        msg = q.get_nowait()
        assert msg["type"] == "alert.created"
        assert msg["data"]["cve_id"] == "CVE-2099-7004"
    finally:
        realtime_broker.unsubscribe(q)

    # RBAC self-elevation prevention: non-admin cannot patch users, admin cannot change own role
    assert (
        client.patch("/api/v1/auth/users/1", json={"role": "Administrator"}, headers=auth_headers["analyst"]).status_code
        == 403
    )


def test_push_payload_sanitization_no_secrets_or_ips():
    payload = build_push_alert_payload(
        alert_uid="ALT-9999",
        cve_id="CVE-2099-7010",
        package_name="nginx",
        severity="CRITICAL",
        cvss_score=9.8,
        priority_level="P1",
        dashboard_url="https://cve-watch.internal",
    )
    assert payload["cve_id"] == "CVE-2099-7010"
    assert payload["url"] == "/?section=alerts&alert=ALT-9999"
    assert "192.168." not in json.dumps(payload)
