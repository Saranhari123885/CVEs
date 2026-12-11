# TechStack CVE Watch — Employee Login & Account Setup Guide

Welcome to **TechStack CVE Watch**. Employees do not self-register; your Security Administrator creates your account and provides either a **Temporary Password** or a **One-Time Setup Token**.

---

## 1. Logging In (Temporary Password Issued — Option A)

1. Open the TechStack CVE Watch dashboard in your browser (`http://localhost:5173` locally).
2. Enter your **Official Email Address** or **Employee ID** (e.g., `priya@company.com` or `EMP-1005`).
3. Enter the **Temporary Password** provided by your administrator. Use the **Eye** icon if you need to verify characters safely before submitting.
4. Click **Sign In**.

### First-Login Password Change (Required)
- On first login (or after an administrator forces a reset), you will be routed directly to **Password Change Required**.
- Dashboard sections remain blocked until you set a personal password meeting policy:
  - Minimum **12 characters**
  - At least **1 uppercase letter** (`A-Z`)
  - At least **1 lowercase letter** (`a-z`)
  - At least **1 digit** (`0-9`)
  - At least **1 special character** (`!@#$...`)
- Once submitted, your temporary password is permanently invalidated and your role-permitted workspace loads automatically.

---

## 2. Activating an Account via Setup Link / Token (Option B)

1. On the Sign In screen, click **Use Setup / Reset Token** (or open the `?setup_token=...` URL shared by your administrator).
2. Paste your **One-Time Setup / Reset Token**.
   - **Validity**: Setup and password-reset tokens expire after `30` minutes (`PASSWORD_RESET_TOKEN_TTL_MINUTES`). This is completely separate from Telegram's `90`-day bot linking invitation.
   - **Single-use**: Once used, the token cannot be reused.
3. Choose and confirm your strong password, then click **Set Password & Continue**.
4. Sign in normally with your Official Email / Employee ID and your new password.

---

## 3. Forgot Password

1. Click **Forgot Password?** on the Sign In screen.
2. Enter your **Official Email or Employee ID**.
3. For security, the application returns a generic non-enumerating confirmation without confirming whether an account exists.
4. If outbound email (`SMTP_ENABLED=false`) is disabled in this environment, contact your **Security Administrator** to issue a single-use password reset token or temporary password from **7. User Management**.

---

## 4. Account Status Messages & Troubleshooting

| Message Shown | Cause | Resolution |
|---|---|---|
| `Invalid credentials.` | Wrong identifier or password. | Verify your Employee ID / Official Email and password; do not guess repeatedly (triggers lockout). |
| `Account temporarily locked due to repeated failed attempts.` (`423`) | 5+ consecutive failed login attempts (`LOGIN_LOCKOUT_THRESHOLD`). | Wait 15 minutes (`LOGIN_LOCKOUT_MINUTES`) or contact an admin to reset password / clear lock. |
| `Account is suspended. Contact a Security Administrator.` (`403`) | Admin suspended account. | Contact your Security Administrator to review and reactivate. |
| `Account is deactivated.` (`403`) | Offboarded or deactivated account. | Contact HR/Security Administration if unintentional. |
| `Account pending initial password setup...` (`403`) | Option B setup has not been completed yet. | Click **Use Setup / Reset Token** with your setup token, or ask an admin to reissue one. |
| `Access Denied (403)` inside dashboard | Your assigned role does not grant permission for that module. | Click **Return to Permitted Workspace** or request role review from your administrator. |

