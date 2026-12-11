# TechStack CVE Watch — Enterprise User Management Guide

This guide explains how authorized administrators (**`SUPER_ADMIN`** and **`SECURITY_ADMIN`**) create, manage, suspend, and offboard employee accounts in TechStack CVE Watch.

---

## 1. Prerequisites & Access Requirements

- Only users whose assigned role holds `users.view` and `users.create` can access **7. User Management** and create accounts (`SUPER_ADMIN` and `SECURITY_ADMIN`).
- **`SECURITY_ADMIN` boundaries**:
  - Can manage `SECURITY_ADMIN` (non-self), `SECURITY_ANALYST`, and `VIEWER` accounts.
  - **Cannot** create, modify, suspend, deactivate, or reset `SUPER_ADMIN` accounts.
  - **Cannot** assign roles or permissions above their own rank (`hierarchy_rank = 70`).
- **Last active `SUPER_ADMIN` protection**: The system blocks suspending, deactivating, or demoting the last active `SUPER_ADMIN` account to prevent administrative lockout.

---

## 2. Creating an Employee Account

1. Sign in to TechStack CVE Watch (`http://localhost:5173`) and open **7. User Management**.
2. Click **Create Employee**.
3. Complete the required fields:
   - **Employee ID**: Unique organization identifier (e.g., `EMP-1005`).
   - **Full Name**: Employee's full name.
   - **Official Email Address**: Valid unique login email (validated on the backend).
   - **Department** and **Designation**: Organizational unit and job title.
   - **Role / Access Level**: Select `SECURITY_ADMIN`, `SECURITY_ANALYST`, `VIEWER`, or an approved custom role (`SUPER_ADMIN` is selectable only by an existing `SUPER_ADMIN`).
   - **Account Status**: `ACTIVE`, `PENDING`, or `SUSPENDED`.
4. Choose an **Initial Credential Option**:

### Option A: Administrator-Generated Temporary Password
- Leave **Custom Temp Password** blank to let the backend generate a cryptographically secure random temporary password (`secrets`), or enter a policy-compliant temporary password (12+ chars, upper, lower, digit, special character).
- Keep **Force password change on first login** checked (recommended).
- Submit the form.
- A **Single-Display Credential Handoff** panel shows the temporary password **once**. Click **Reveal** to copy and share it securely out-of-band (encrypted chat / corporate vault), then click **Dismiss (Clear from Screen)**.
- The employee must change this temporary password immediately upon first login; the dashboard remains locked until the change completes.

### Option B: Employee Password Setup Link / Token
- Select **Option B: Generate One-Time Setup Link / Token**.
- Account status is created as `PENDING` until setup completes.
- Backend generates a single-use, expiring token (`PASSWORD_RESET_TOKEN_TTL_MINUTES`, default `30` minutes) and stores only its **SHA-256 hash** in `password_reset_tokens`.
- Because `SMTP_ENABLED=false` in the default local Windows setup, the API explicitly returns `"email_dispatched": false` and displays the setup token once to the administrator for manual secure handoff. Never assume an email was sent unless SMTP is configured and `email_dispatched` is `true`.

---

## 3. Sharing Temporary Credentials Safely

1. Never send temporary passwords or setup tokens in unencrypted group chats or plaintext email alongside usernames in the same message.
2. Share the **Employee ID / Email** in one channel and the **temporary credential** via an approved encrypted channel or password-manager one-time share.
3. Instruct the employee to sign in immediately via `http://localhost:5173` and complete their password change.
4. Once changed, the temporary password or setup token is permanently invalidated.

---

## 4. Handling Password Resets & Session Revocation

1. Locate the employee in **7. User Management** using search (`Employee ID`, `Name`, or `Email`) or filters (`Role`, `Department`, `Status`).
2. To issue a password reset:
   - Click the **Key (Reset Password)** action button on the employee row.
   - Choose **Option A (Temporary Password)** or **Option B (Single-Use Reset Token)**.
   - Submitting revokes **all active sessions** (`UserSession.is_revoked = True`) immediately and invalidates previous credentials.
3. To revoke sessions without resetting the password:
   - Click **View** on the employee row to open the detail drawer, then click **Revoke Sessions**.
   - Every active JWT/refresh session for that user is immediately rejected on subsequent API calls.
4. Lifecycle state controls:
   - **Suspend**: Temporarily blocks login (`403 Account suspended`) and revokes active sessions.
   - **Deactivate**: Offboards the employee (`is_active = False`, `account_status = DEACTIVATED`) and revokes sessions.
   - **Reactivate**: Restores `ACTIVE` status.

---

## 5. Viewing Account Audit History

- Open the user's **View** drawer to inspect active/revoked sessions and account audit events (`USER_CREATED`, `USER_UPDATED`, `ROLE_CHANGED`, `ACCOUNT_SUSPENDED`, `PASSWORD_RESET_REQUESTED`, `FIRST_LOGIN_PASSWORD_CHANGED`, `SESSION_REVOKED`, etc.).
- Full audit history across all modules is available in **9. Audit Logs** (`audit.view`). Passwords, temporary credentials, hashes, session tokens, and reset tokens are never recorded.

