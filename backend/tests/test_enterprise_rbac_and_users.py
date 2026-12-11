"""Comprehensive tests for Enterprise User Management, Argon2id Auth, HttpOnly/CSRF Sessions, and Granular RBAC."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

import app.api.deps as deps_mod
from app.core.config import get_settings
from app.core.security import hash_password, hash_token_sha256, verify_password
from app.models.rbac import PasswordResetToken, UserSession
from app.models.system import AuditLog, User


@pytest.fixture(autouse=True)
def _reset_rate_buckets():
    deps_mod._rate_buckets.clear()
    deps_mod._login_rate_buckets.clear()
    yield
    deps_mod._rate_buckets.clear()
    deps_mod._login_rate_buckets.clear()


def _create_user_via_api(client, headers, employee_id="EMP-2001", email="alice@company.internal", role="SECURITY_ANALYST", password_mode="TEMP_PASSWORD"):
    return client.post(
        "/api/v1/users",
        json={
            "employee_id": employee_id,
            "full_name": f"Employee {employee_id}",
            "email": email,
            "department": "Security Operations",
            "designation": "Analyst",
            "role": role,
            "account_status": "ACTIVE",
            "password_mode": password_mode,
            "force_password_change": True,
            "phone_number": "+919876543210",
            "reporting_manager": "CISO",
            "description": "Test created account",
        },
        headers=headers,
    )


def test_account_creation_validation_duplicates_and_authorization(client, db_session, auth_headers):
    # 1. SUPER_ADMIN can create Option A employee account (Argon2id temp password, shown once)
    res = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-3001", email="priya@company.internal", role="SECURITY_ANALYST")
    assert res.status_code == 201
    body = res.json()
    assert body["password_mode"] == "TEMP_PASSWORD"
    assert body["email_dispatched"] is False
    temp_pwd = body["temporary_password"]
    assert len(temp_pwd) >= 14
    created_id = body["user"]["id"]

    # Stored hash must be Argon2id, not plaintext
    db_user = db_session.get(User, created_id)
    assert db_user is not None
    assert db_user.password_hash.startswith("$argon2id$")
    assert verify_password(temp_pwd, db_user.password_hash)
    assert db_user.must_change_password is True

    # GET /users never returns password hash or temp password
    list_res = client.get("/api/v1/users?search=EMP-3001", headers=auth_headers["admin"])
    assert list_res.status_code == 200
    assert "password_hash" not in list_res.text
    assert temp_pwd not in list_res.text

    # 2. Duplicate email rejected (409)
    dup_email = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-3002", email="priya@company.internal")
    assert dup_email.status_code == 409

    # 3. Duplicate Employee ID rejected (409)
    dup_emp = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-3001", email="other@company.internal")
    assert dup_emp.status_code == 409

    # 4. Invalid role rejected (400)
    bad_role = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-3003", email="badrole@company.internal", role="FAKE_SUPER_ROLE")
    assert bad_role.status_code == 400

    # 5. Unauthorized roles cannot create employee accounts (403)
    unauth_analyst = _create_user_via_api(client, auth_headers["analyst"], employee_id="EMP-3004", email="u1@company.internal")
    assert unauth_analyst.status_code == 403
    unauth_auditor = _create_user_via_api(client, auth_headers["auditor"], employee_id="EMP-3005", email="u2@company.internal")
    assert unauth_auditor.status_code == 403
    no_auth = client.post("/api/v1/users", json={"employee_id": "EMP-X", "full_name": "X", "email": "x@x.com", "department": "D", "designation": "D"})
    assert no_auth.status_code == 401

    # 6. Option B (SETUP_LINK) creates single-use setup token with PENDING status
    opt_b = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-3006", email="setup@company.internal", role="VIEWER", password_mode="SETUP_LINK")
    assert opt_b.status_code == 201
    b_data = opt_b.json()
    assert b_data["password_mode"] == "SETUP_LINK"
    assert b_data["setup_token"]
    assert b_data["user"]["account_status"] == "PENDING"
    # Setup token is stored hashed, never plaintext
    tok_row = db_session.scalar(select(PasswordResetToken).where(PasswordResetToken.user_id == b_data["user"]["id"]))
    assert tok_row is not None
    assert tok_row.token_hash == hash_token_sha256(b_data["setup_token"])
    assert tok_row.token_hash != b_data["setup_token"]


def test_login_first_login_pwd_change_lockout_cookies_and_sessions(client, db_session, auth_headers):
    # Admin creates employee with Option A temporary password
    res = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-4001", email="bob@company.internal", role="SECURITY_ANALYST")
    assert res.status_code == 201
    temp_pwd = res.json()["temporary_password"]
    emp_id = res.json()["user"]["id"]

    # Login via Official Email sets HttpOnly + CSRF cookies and marks requires_password_change=True
    login_res = client.post("/api/v1/auth/login", json={"identifier": "bob@company.internal", "password": temp_pwd})
    assert login_res.status_code == 200
    assert login_res.json()["requires_password_change"] is True
    assert "cvewatch_access" in login_res.cookies
    assert "cvewatch_refresh" in login_res.cookies
    csrf_cookie = login_res.cookies.get("cvewatch_csrf")
    assert csrf_cookie

    # While must_change_password=True, normal dashboard APIs are blocked (403)
    blocked_dash = client.get("/api/v1/dashboard/overview")
    assert blocked_dash.status_code == 403
    assert "Password change required" in blocked_dash.json()["detail"]

    # State-changing cookie request without X-CSRF-Token is rejected (403)
    no_csrf = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": temp_pwd, "new_password": "NewStrongPassword#2026"},
    )
    assert no_csrf.status_code == 403

    # Valid change-password with CSRF header unlocks account & rotates password
    chg = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": temp_pwd, "new_password": "NewStrongPassword#2026"},
        headers={"X-CSRF-Token": csrf_cookie},
    )
    assert chg.status_code == 200

    # Temporary password is invalidated
    old_login = client.post("/api/v1/auth/login", json={"identifier": "EMP-4001", "password": temp_pwd})
    assert old_login.status_code == 401

    # Login via Employee ID with new password succeeds and unlocks dashboard
    new_login = client.post("/api/v1/auth/login", json={"identifier": "EMP-4001", "password": "NewStrongPassword#2026"})
    assert new_login.status_code == 200
    assert new_login.json()["requires_password_change"] is False
    csrf2 = new_login.cookies.get("cvewatch_csrf")

    ok_dash = client.get("/api/v1/dashboard/overview")
    assert ok_dash.status_code == 200

    # Refresh token rotation succeeds
    ref = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf2})
    assert ref.status_code == 200
    csrf3 = ref.cookies.get("cvewatch_csrf") or csrf2

    # Logout revokes session and blocks subsequent authenticated calls
    lo = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf3})
    assert lo.status_code == 200
    after_lo = client.get("/api/v1/dashboard/overview")
    assert after_lo.status_code == 401

    # Fresh login followed by Admin revoke-sessions invalidates session immediately
    relogin = client.post("/api/v1/auth/login", json={"identifier": "EMP-4001", "password": "NewStrongPassword#2026"})
    assert relogin.status_code == 200
    rev = client.post(f"/api/v1/users/{emp_id}/revoke-sessions", headers=auth_headers["admin"])
    assert rev.status_code == 200
    after_rev = client.get("/api/v1/dashboard/overview")
    assert after_rev.status_code == 401

    # Clear cookies and test progressive account lockout on repeated invalid attempts
    client.cookies.clear()
    settings = get_settings()
    for _ in range(settings.LOGIN_LOCKOUT_THRESHOLD):
        bad = client.post("/api/v1/auth/login", json={"identifier": "bob@company.internal", "password": "WrongPassword!99"})
    assert bad.status_code in (401, 423)
    locked = client.post("/api/v1/auth/login", json={"identifier": "bob@company.internal", "password": "NewStrongPassword#2026"})
    assert locked.status_code == 423


def test_suspended_deactivated_and_password_reset_lifecycle(client, db_session, auth_headers):
    # Create Option B pending user and complete initial password setup
    res = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-5001", email="carol@company.internal", role="VIEWER", password_mode="SETUP_LINK")
    assert res.status_code == 201
    uid = res.json()["user"]["id"]
    setup_tok = res.json()["setup_token"]

    # Pending user cannot sign in before setup
    pending_login = client.post("/api/v1/auth/login", json={"identifier": "carol@company.internal", "password": "AnyPassword123!"})
    assert pending_login.status_code in (401, 403)

    # Complete setup using single-use token
    setup_res = client.post("/api/v1/auth/setup-password", json={"token": setup_tok, "new_password": "CarolStrong#Password1"})
    assert setup_res.status_code == 200

    # Reusing setup token fails
    reuse_res = client.post("/api/v1/auth/setup-password", json={"token": setup_tok, "new_password": "CarolStrong#Password2"})
    assert reuse_res.status_code == 400

    # Suspend user -> login fails 403
    susp = client.post(f"/api/v1/users/{uid}/suspend", headers=auth_headers["admin"])
    assert susp.status_code == 200
    susp_login = client.post("/api/v1/auth/login", json={"identifier": "carol@company.internal", "password": "CarolStrong#Password1"})
    assert susp_login.status_code == 403
    client.cookies.clear()

    # Reactivate then Deactivate -> login fails 403
    assert client.post(f"/api/v1/users/{uid}/reactivate", headers=auth_headers["admin"]).status_code == 200
    assert client.post(f"/api/v1/users/{uid}/deactivate", headers=auth_headers["admin"]).status_code == 200
    deact_login = client.post("/api/v1/auth/login", json={"identifier": "carol@company.internal", "password": "CarolStrong#Password1"})
    assert deact_login.status_code == 403
    client.cookies.clear()

    # Non-enumerating forgot-password returns identical generic 200 message for existent vs non-existent emails
    fg_real = client.post("/api/v1/auth/forgot-password", json={"identifier": "carol@company.internal"})
    fg_fake = client.post("/api/v1/auth/forgot-password", json={"identifier": "nonexistent.person@company.internal"})
    assert fg_real.status_code == 200
    assert fg_fake.status_code == 200
    assert fg_real.json()["message"] == fg_fake.json()["message"]

    # Valid reset token works once, revokes sessions, and rejects expired tokens
    assert client.post(f"/api/v1/users/{uid}/reactivate", headers=auth_headers["admin"]).status_code == 200
    rst_ok = client.post(f"/api/v1/users/{uid}/reset-password", json={"mode": "SETUP_LINK"}, headers=auth_headers["admin"])
    assert rst_ok.status_code == 200
    ok_tok = rst_ok.json()["setup_token"]
    assert client.post("/api/v1/auth/reset-password", json={"token": ok_tok, "new_password": "CarolReset#Password2"}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"identifier": "carol@company.internal", "password": "CarolReset#Password2"}).status_code == 200
    client.cookies.clear()

    rst = client.post(f"/api/v1/users/{uid}/reset-password", json={"mode": "SETUP_LINK"}, headers=auth_headers["admin"])
    assert rst.status_code == 200
    raw_rst_tok = rst.json()["setup_token"]
    tok_row = db_session.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token_sha256(raw_rst_tok))
    )
    assert tok_row is not None
    # Verify reset TTL is ~30 minutes, completely independent of Telegram 90-day linking
    assert tok_row.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc) + timedelta(hours=2)
    tok_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    exp_res = client.post("/api/v1/auth/reset-password", json={"token": raw_rst_tok, "new_password": "ExpiredFail#Password1"})
    assert exp_res.status_code == 400


def test_enterprise_rbac_hierarchy_anti_escalation_and_audit_redaction(client, db_session, auth_headers):
    # Create a SECURITY_ADMIN via SUPER_ADMIN
    sec_adm_res = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-6001", email="secadmin@company.internal", role="SECURITY_ADMIN")
    assert sec_adm_res.status_code == 201
    sec_adm_id = sec_adm_res.json()["user"]["id"]
    sec_adm_pwd = sec_adm_res.json()["temporary_password"]

    # Sign in & clear forced password change
    sa_login = client.post("/api/v1/auth/login", json={"identifier": "secadmin@company.internal", "password": sec_adm_pwd})
    assert sa_login.status_code == 200
    sa_tok = sa_login.json()["access_token"]
    sa_csrf = sa_login.cookies.get("cvewatch_csrf")
    assert client.post(
        "/api/v1/auth/change-password",
        json={"current_password": sec_adm_pwd, "new_password": "SecAdmin#Strong2026"},
        headers={"Authorization": f"Bearer {sa_tok}", "X-CSRF-Token": sa_csrf},
    ).status_code == 200
    client.cookies.clear()
    sa_login2 = client.post("/api/v1/auth/login", json={"identifier": "secadmin@company.internal", "password": "SecAdmin#Strong2026"})
    sa_headers = {"Authorization": f"Bearer {sa_login2.json()['access_token']}"}
    client.cookies.clear()

    # 1. SECURITY_ADMIN cannot promote themselves or modify SUPER_ADMIN
    self_escalate = client.patch(f"/api/v1/users/{sec_adm_id}", json={"role": "SUPER_ADMIN"}, headers=sa_headers)
    assert self_escalate.status_code == 403

    super_admin_row = db_session.scalar(select(User).where(User.role == "SUPER_ADMIN"))
    assert super_admin_row is not None
    mod_super = client.patch(f"/api/v1/users/{super_admin_row.id}", json={"designation": "Compromised"}, headers=sa_headers)
    assert mod_super.status_code == 403
    susp_super = client.post(f"/api/v1/users/{super_admin_row.id}/suspend", headers=sa_headers)
    assert susp_super.status_code == 403
    create_super = _create_user_via_api(client, sa_headers, employee_id="EMP-6002", email="rogue@company.internal", role="SUPER_ADMIN")
    assert create_super.status_code == 403

    # SECURITY_ADMIN CAN create a SECURITY_ANALYST
    ok_child = _create_user_via_api(client, sa_headers, employee_id="EMP-6003", email="junior@company.internal", role="SECURITY_ANALYST")
    assert ok_child.status_code == 201

    # SECURITY_ADMIN cannot alter system settings or create custom roles (roles.manage / system_config.manage)
    assert client.post("/api/v1/roles", json={"name": "CUSTOM_X", "display_name": "X", "permissions": ["dashboard.view"]}, headers=sa_headers).status_code == 403
    assert client.get("/api/v1/settings/app", headers=sa_headers).status_code == 403

    # 2. Last active SUPER_ADMIN cannot be deactivated, suspended, or demoted
    all_supers = db_session.scalars(select(User).where(User.role == "SUPER_ADMIN", User.account_status == "ACTIVE")).all()
    if len(all_supers) == 1:
        only_super = all_supers[0]
        assert client.post(f"/api/v1/users/{only_super.id}/suspend", headers=auth_headers["admin"]).status_code in (400, 409)
        assert client.patch(f"/api/v1/users/{only_super.id}", json={"role": "VIEWER"}, headers=auth_headers["admin"]).status_code in (400, 409)

    # 3. SECURITY_ANALYST restrictions
    assert client.get("/api/v1/users", headers=auth_headers["analyst"]).status_code == 403
    assert client.get("/api/v1/roles", headers=auth_headers["analyst"]).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=auth_headers["analyst"]).status_code == 403

    # 4. VIEWER restrictions vs allowed read-only endpoints
    assert client.get("/api/v1/dashboard/overview", headers=auth_headers["auditor"]).status_code == 200
    assert client.get("/api/v1/cves", headers=auth_headers["auditor"]).status_code == 200
    assert client.get("/api/v1/matches", headers=auth_headers["auditor"]).status_code == 200
    assert client.get("/api/v1/reports/types", headers=auth_headers["auditor"]).status_code == 200
    assert client.post("/api/v1/alerts/ALT-NONE/investigate", json={"action": "ACKNOWLEDGE", "notes": "Try"}, headers=auth_headers["auditor"]).status_code == 403
    assert client.post("/api/v1/inventory/os", json={"distribution_name": "Ubuntu"}, headers=auth_headers["auditor"]).status_code == 403

    # 5. SUPER_ADMIN custom role creation & runtime enforcement
    custom_res = client.post(
        "/api/v1/roles",
        json={
            "name": "AUDIT_EXAMINER",
            "display_name": "Audit Examiner",
            "description": "Can inspect audit logs and system health only",
            "permissions": ["dashboard.view", "audit.view", "system_health.view"],
        },
        headers=auth_headers["admin"],
    )
    assert custom_res.status_code == 201
    assert set(custom_res.json()["permissions"]) == {"dashboard.view", "audit.view", "system_health.view"}

    examiner_res = _create_user_via_api(client, auth_headers["admin"], employee_id="EMP-6004", email="examiner@company.internal", role="AUDIT_EXAMINER")
    assert examiner_res.status_code == 201
    examiner_pwd = examiner_res.json()["temporary_password"]
    ex_l1 = client.post("/api/v1/auth/login", json={"identifier": "EMP-6004", "password": examiner_pwd})
    ex_csrf = ex_l1.cookies.get("cvewatch_csrf")
    client.post(
        "/api/v1/auth/change-password",
        json={"current_password": examiner_pwd, "new_password": "Examiner#Strong2026"},
        headers={"Authorization": f"Bearer {ex_l1.json()['access_token']}", "X-CSRF-Token": ex_csrf},
    )
    client.cookies.clear()
    ex_l2 = client.post("/api/v1/auth/login", json={"identifier": "EMP-6004", "password": "Examiner#Strong2026"})
    ex_hdr = {"Authorization": f"Bearer {ex_l2.json()['access_token']}"}
    client.cookies.clear()
    assert client.get("/api/v1/audit-logs", headers=ex_hdr).status_code == 200
    assert client.get("/api/v1/system/health", headers=ex_hdr).status_code == 200
    assert client.get("/api/v1/users", headers=ex_hdr).status_code == 403
    assert client.get("/api/v1/cves", headers=ex_hdr).status_code == 403

    # Verify AuditLog recorded account & permission events cleanly without leaking secrets
    audits = db_session.scalars(select(AuditLog)).all()
    actions = {a.action for a in audits}
    assert "USER_CREATED" in actions
    assert "ROLE_ASSIGNED" in actions
    assert "PERMISSION_CHANGED" in actions
    assert "FIRST_LOGIN_PASSWORD_CHANGED" in actions
    assert "LOGIN_SUCCESS" in actions
    for a in audits:
        serialized = str(a.details_json or {})
        assert sec_adm_pwd not in serialized
        assert "SecAdmin#Strong2026" not in serialized
        assert "Examiner#Strong2026" not in serialized
        assert "$argon2id$" not in serialized


def test_remove_notification_telegram_recipient_and_push_subscription(client, db_session, auth_headers):
    from app.models.notifications import BrowserPushSubscription
    from app.models.telegram import NotificationDelivery, TelegramRecipient

    tg_rec = TelegramRecipient(
        full_name="Temp Operator",
        role_title="SOC Analyst",
        telegram_chat_id="9988776655",
        status="APPROVED",
        is_active=True,
    )
    db_session.add(tg_rec)
    db_session.flush()

    deliv = NotificationDelivery(
        recipient_id=tg_rec.id,
        channel="TELEGRAM",
        is_test=True,
        severity_label="INFO",
        status="ACCEPTED",
        rendered_message="test",
    )
    db_session.add(deliv)

    analyst_user = db_session.scalar(select(User).where(User.username == "test_analyst"))
    sub = BrowserPushSubscription(
        user_id=analyst_user.id,
        endpoint="https://push.example.invalid/sub-delete-1",
        endpoint_hash=hash_token_sha256("https://push.example.invalid/sub-delete-1"),
        p256dh_key="p256",
        auth_key="auth",
        device_label="Temp Browser",
        status="ACTIVE",
        is_active=True,
    )
    db_session.add(sub)
    db_session.commit()

    # Non-admin cannot delete Telegram recipient
    assert client.delete(f"/api/v1/telegram/recipients/{tg_rec.id}", headers=auth_headers["analyst"]).status_code == 403
    # Admin removes Telegram recipient while preserving audit delivery history
    tg_del = client.delete(f"/api/v1/telegram/recipients/{tg_rec.id}", headers=auth_headers["admin"])
    assert tg_del.status_code == 200
    assert tg_del.json()["removed"] is True
    assert db_session.get(TelegramRecipient, tg_rec.id) is None
    db_session.refresh(deliv)
    assert deliv.recipient_id is None

    # Another non-admin cannot delete analyst's push subscription; owner or admin can
    assert client.delete(f"/api/v1/push/subscriptions/{sub.id}", headers=auth_headers["auditor"]).status_code == 403
    push_del = client.delete(f"/api/v1/push/subscriptions/{sub.id}", headers=auth_headers["analyst"])
    assert push_del.status_code == 200
    assert push_del.json()["removed"] is True
    assert db_session.get(BrowserPushSubscription, sub.id) is None


def test_notification_account_association_and_privacy_isolation(client, db_session, auth_headers):
    from app.models.notifications import BrowserPushSubscription
    from app.models.telegram import NotificationDelivery, TelegramRecipient

    # 1. Employee 90-day Telegram linking token binds strictly to authenticated account
    tok_res = client.post("/api/v1/telegram/link-token", headers=auth_headers["analyst"])
    assert tok_res.status_code == 200
    assert tok_res.json()["ttl_days"] == 90
    raw_link_token = tok_res.json()["link_token"]

    # Another non-admin employee cannot hijack the link token
    hijack_tg = client.post(
        "/api/v1/telegram/register",
        json={"link_token": raw_link_token, "telegram_chat_id": "555111222", "full_name": "Hijacker"},
        headers=auth_headers["auditor"],
    )
    assert hijack_tg.status_code == 403

    # Owning employee registers successfully; record is bound to analyst's user_id
    analyst_user = db_session.scalar(select(User).where(User.username == "test_analyst"))
    auditor_user = db_session.scalar(select(User).where(User.username == "test_auditor"))
    own_tg = client.post(
        "/api/v1/telegram/register",
        json={"link_token": raw_link_token, "telegram_chat_id": "555111222", "full_name": "Analyst TG"},
        headers=auth_headers["analyst"],
    )
    assert own_tg.status_code == 201
    tg_rec = db_session.get(TelegramRecipient, own_tg.json()["id"])
    assert tg_rec is not None
    assert tg_rec.user_id == analyst_user.id

    # Seed deliveries & subscriptions for analyst vs auditor
    sub_analyst = BrowserPushSubscription(
        user_id=analyst_user.id,
        endpoint="https://push.example.invalid/analyst-dev",
        endpoint_hash=hash_token_sha256("https://push.example.invalid/analyst-dev"),
        p256dh_key="k1",
        auth_key="a1",
        device_label="Analyst Laptop",
        status="ACTIVE",
        is_active=True,
    )
    db_session.add(sub_analyst)
    db_session.flush()

    db_session.add(
        NotificationDelivery(
            recipient_id=tg_rec.id,
            channel="TELEGRAM",
            is_test=True,
            severity_label="INFO",
            status="ACCEPTED",
            rendered_message="analyst private msg",
        )
    )
    db_session.add(
        NotificationDelivery(
            push_subscription_id=sub_analyst.id,
            channel="BROWSER_PUSH",
            is_test=True,
            severity_label="INFO",
            status="ACCEPTED",
            rendered_message="analyst private push",
        )
    )
    db_session.commit()

    # Non-admin cannot list scope=all push subscriptions
    assert client.get("/api/v1/push/subscriptions?scope=all", headers=auth_headers["auditor"]).status_code == 403

    # Auditor sees zero of analyst's personal Telegram / Push / unified delivery records
    assert len(client.get("/api/v1/telegram/history", headers=auth_headers["auditor"]).json()["items"]) == 0
    assert len(client.get("/api/v1/push/history", headers=auth_headers["auditor"]).json()["items"]) == 0
    assert len(client.get("/api/v1/notifications/history", headers=auth_headers["auditor"]).json()["items"]) == 0

    # Analyst sees their own 1 Telegram + 1 Push delivery, Admin sees all
    assert len(client.get("/api/v1/telegram/history", headers=auth_headers["analyst"]).json()["items"]) == 1
    assert len(client.get("/api/v1/notifications/history", headers=auth_headers["analyst"]).json()["items"]) == 2
    assert len(client.get("/api/v1/notifications/history", headers=auth_headers["admin"]).json()["items"]) >= 2



