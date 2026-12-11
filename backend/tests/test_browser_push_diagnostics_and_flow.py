"""Phase 6 Tests: Browser Push VAPID validation, expirationTime persistence, CSRF/Auth, diagnostics, and delivery stages."""

import base64
from datetime import datetime, timezone
from pathlib import Path

from pywebpush import WebPushException
from sqlalchemy import select

from app.api.routes.browser_push import get_push_client
from app.core.config import get_settings
from app.main import app
from app.models.notifications import BrowserPushSubscription
from app.models.system import AuditLog
from app.services.browser_push_service import WebPushClient, validate_vapid_public_key_format


VALID_PUB_B64 = base64.urlsafe_b64encode(b"\x04" + b"A" * 64).rstrip(b"=").decode("ascii")


def test_vapid_key_format_and_endpoint_validation(client, auth_headers, monkeypatch):
    ok_valid, err_valid, nbytes = validate_vapid_public_key_format(VALID_PUB_B64)
    assert ok_valid is True
    assert err_valid is None
    assert nbytes == 65

    ok_bad_len, err_len, _ = validate_vapid_public_key_format("AAAA")
    assert ok_bad_len is False
    assert "expected 65-byte" in (err_len or "")

    ok_bad_chars, _, _ = validate_vapid_public_key_format("not*valid*base64url!")
    assert ok_bad_chars is False

    monkeypatch.setenv("BROWSER_PUSH_ENABLED", "true")
    monkeypatch.setenv("VAPID_PUBLIC_KEY", VALID_PUB_B64)
    monkeypatch.setenv("VAPID_PRIVATE_KEY", "SECRET_PRIVATE_KEY_NEVER_EXPOSED")
    get_settings.cache_clear()
    try:
        res = client.get("/api/v1/push/vapid-public-key", headers=auth_headers["analyst"])
        assert res.status_code == 200
        data = res.json()
        assert data["vapid_key_valid"] is True
        assert data["vapid_decoded_bytes"] == 65
        assert "SECRET_PRIVATE_KEY_NEVER_EXPOSED" not in res.text
    finally:
        get_settings.cache_clear()


def test_subscription_persistence_expiration_reuse_csrf_and_auth(client, db_session, auth_headers):
    # Unauthenticated request rejected (401)
    payload = {
        "endpoint": "https://fcm.googleapis.com/fcm/send/e2e-chrome-sub-1",
        "keys": {"p256dh": "BTestP256dhKeyValue123456", "auth": "TestAuthKey12"},
        "expiration_time": 1893456000000,  # 2030-01-01T00:00:00Z in ms
        "device_label": "Windows Chrome",
    }
    assert client.post("/api/v1/push/subscribe", json=payload).status_code == 401

    # Cookie auth without X-CSRF-Token rejected (403)
    settings = get_settings()
    login = client.post("/api/v1/auth/login", json={"identifier": "admin", "password": settings.BOOTSTRAP_ADMIN_PASSWORD})
    assert login.status_code == 200
    csrf_tok = login.cookies.get("cvewatch_csrf")
    no_csrf = client.post("/api/v1/push/subscribe", json=payload)
    assert no_csrf.status_code == 403
    assert "csrf" in no_csrf.text.lower()

    # Valid cookie + CSRF creates subscription with expiration_time persisted
    ok1 = client.post(
        "/api/v1/push/subscribe",
        json=payload,
        headers={"X-CSRF-Token": csrf_tok, "X-Request-ID": "PUSH-CORR-001"},
    )
    assert ok1.status_code == 201
    d1 = ok1.json()
    assert d1["persisted"] is True
    assert d1["status"] == "ACTIVE"
    assert d1["correlation_id"] == "PUSH-CORR-001"
    assert d1["expiration_time"].startswith("2030-01-01")

    # Compatible re-registration reuses same row ID without creating duplicates
    payload["device_label"] = "Windows Chrome Renamed"
    ok2 = client.post(
        "/api/v1/push/subscribe",
        json=payload,
        headers={"X-CSRF-Token": csrf_tok},
    )
    assert ok2.status_code == 201
    assert ok2.json()["id"] == d1["id"]
    db_session.expire_all()
    persisted_row = db_session.scalar(
        select(BrowserPushSubscription).where(BrowserPushSubscription.id == d1["id"])
    )
    assert persisted_row is not None
    assert persisted_row.device_label == "Windows Chrome Renamed"
    assert persisted_row.expiration_time is not None
    assert db_session.query(BrowserPushSubscription).filter_by(user_id=d1["user_id"]).count() == 1
    client.cookies.clear()

    # Malformed expiration_time is rejected cleanly (400/422)
    bad_exp = {**payload, "endpoint": "https://fcm.googleapis.com/fcm/send/e2e-bad-exp", "expiration_time": "not-a-timestamp"}
    bad_exp_res = client.post("/api/v1/push/subscribe", json=bad_exp, headers=auth_headers["analyst"])
    assert bad_exp_res.status_code in (400, 422)

    # Another user cannot claim the same endpoint (403)
    hijack = client.post("/api/v1/push/subscribe", json=payload, headers=auth_headers["auditor"])
    assert hijack.status_code == 403


def test_diagnostics_audit_and_delivery_stages_never_conflate_display(client, db_session, auth_headers):
    # 1. Client records PUSH_SERVICE_UNAVAILABLE diagnostic safely without leaking endpoints/keys
    diag_res = client.post(
        "/api/v1/push/diagnostics",
        json={
            "diagnostic_category": "PUSH_SERVICE_UNAVAILABLE",
            "browser_error_name": "AbortError",
            "safe_message": "Registration failed - push service error",
            "registration_stage": "PUSH_SUBSCRIBE",
            "correlation_id": "PUSH-DIAG-777",
        },
        headers=auth_headers["analyst"],
    )
    assert diag_res.status_code == 200
    assert diag_res.json()["recorded"] is True
    assert diag_res.json()["diagnostic_category"] == "PUSH_SERVICE_UNAVAILABLE"

    bad_diag = client.post(
        "/api/v1/push/diagnostics",
        json={
            "diagnostic_category": "NOT_A_VALID_CATEGORY",
            "browser_error_name": "Error",
            "safe_message": "invalid category",
            "registration_stage": "INIT",
        },
        headers=auth_headers["analyst"],
    )
    assert bad_diag.status_code == 422

    audit_row = db_session.scalar(select(AuditLog).where(AuditLog.action == "BROWSER_PUSH_DIAGNOSTIC"))
    assert audit_row is not None
    assert audit_row.resource_id == "PUSH-DIAG-777"
    assert audit_row.details_json["diagnostic_category"] == "PUSH_SERVICE_UNAVAILABLE"

    # 2. Successful push test reports SENT_TO_PUSH_SERVICE (NEVER DISPLAYED from HTTP 200/201)
    sub_res = client.post(
        "/api/v1/push/subscribe",
        json={
            "endpoint": "https://fcm.googleapis.com/fcm/send/stage-check-1",
            "keys": {"p256dh": "BTestP256dhKeyValue123456", "auth": "TestAuthKey12"},
            "device_label": "Stage Chrome",
        },
        headers=auth_headers["analyst"],
    )
    sub_id = sub_res.json()["id"]

    wp_ok = WebPushClient(
        enabled=True,
        vapid_public_key=VALID_PUB_B64,
        vapid_private_key="PrivateKeyExample",
        sender_fn=lambda **kw: None,
    )
    app.dependency_overrides[get_push_client] = lambda: wp_ok
    try:
        t_ok = client.post("/api/v1/push/test", json={"subscription_id": sub_id}, headers=auth_headers["analyst"])
    finally:
        app.dependency_overrides.pop(get_push_client, None)
    assert t_ok.status_code == 200
    assert t_ok.json()["status"] == "ACCEPTED"
    assert t_ok.json()["delivery_stage"] == "SENT_TO_PUSH_SERVICE"
    assert t_ok.json()["delivery_stage"] != "DISPLAYED"

    # 3. 410 Gone marks subscription EXPIRED and sets delivery_stage == "EXPIRED"
    class Fake410:
        status_code = 410

    wp_410 = WebPushClient(
        enabled=True,
        vapid_public_key=VALID_PUB_B64,
        vapid_private_key="PrivateKeyExample",
        sender_fn=lambda **kw: (_ for _ in ()).throw(WebPushException("Gone", response=Fake410())),
        max_retries=1,
    )
    app.dependency_overrides[get_push_client] = lambda: wp_410
    try:
        t_410 = client.post("/api/v1/push/test", json={"subscription_id": sub_id}, headers=auth_headers["analyst"])
    finally:
        app.dependency_overrides.pop(get_push_client, None)
    assert t_410.status_code == 200
    assert t_410.json()["subscription_status"] == "EXPIRED"
    assert t_410.json()["delivery_stage"] == "EXPIRED"


def test_service_worker_file_has_required_handlers():
    sw_path = Path(__file__).resolve().parents[2] / "frontend" / "public" / "sw.js"
    content = sw_path.read_text(encoding="utf-8")
    for required in (
        "skipWaiting",
        "clients.claim",
        "addEventListener('push'",
        "showNotification",
        "SW_PUSH_DISPLAYED",
        "SW_PUSH_ERROR",
        "addEventListener('notificationclick'",
        "openWindow",
    ):
        assert required in content
