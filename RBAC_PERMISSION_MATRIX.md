# TechStack CVE Watch — RBAC Role & Permission Matrix

TechStack CVE Watch enforces **deny-by-default permission-based access control** on every backend FastAPI route (`require_permission(...)`) backed by database tables (`roles`, `permissions`, `role_permissions`) and mirrored in UI navigation and action visibility.

---

## 1. Predefined System Roles

| Role Identifier | Hierarchy Rank | Intended Job Function | Protected? |
|---|---:|---|---|
| `SUPER_ADMIN` | `100` | Full enterprise platform owner, manages all users, roles, system configuration, and security policies. | Yes — immutable permission set; `SECURITY_ADMIN` cannot modify; last active account protected. |
| `SECURITY_ADMIN` | `70` | Security operations admin managing inventory, CVE monitoring sources, alerts, notification recipients, and non-`SUPER_ADMIN` employees. | System role |
| `SECURITY_ANALYST` | `40` | SOC / vulnerability analyst investigating findings, updating remediation status, managing inventory, and subscribing to own notifications. | System role |
| `VIEWER` | `10` | Read-only auditor / stakeholder viewing permitted dashboards, inventory, CVE records, findings, and reports. | System role |

*Legacy role strings (`Administrator`, `Security Analyst`, `Read-only Auditor`) are automatically normalized to their canonical enterprise roles (`SUPER_ADMIN`, `SECURITY_ANALYST`, `VIEWER`) for backward compatibility.*

---

## 2. Complete 24-Permission Matrix

| Category | Permission Code | `SUPER_ADMIN` | `SECURITY_ADMIN` | `SECURITY_ANALYST` | `VIEWER` | Description |
|---|---|---:|---:|---:|---:|---|
| Dashboard | `dashboard.view` | ALLOW | ALLOW | ALLOW | ALLOW | View executive security overview |
| Inventory | `inventory.view` | ALLOW | ALLOW | ALLOW | ALLOW | View technology packages and OS profiles |
| Inventory | `inventory.manage` | ALLOW | ALLOW | ALLOW | — | Import inventory snapshots and register OS metadata |
| CVE | `cve.view` | ALLOW | ALLOW | ALLOW | ALLOW | View synced CVE intelligence and sync jobs |
| CVE | `cve.manage` | ALLOW | ALLOW | — | — | Trigger manual CVE syncs and toggle intelligence sources |
| Findings | `findings.view` | ALLOW | ALLOW | ALLOW | ALLOW | View matched findings and alerts |
| Findings | `findings.investigate` | ALLOW | ALLOW | ALLOW | — | Record alert investigation actions and notes |
| Findings | `findings.update_status` | ALLOW | ALLOW | ALLOW | — | Update verification and remediation status |
| Reports | `reports.view` | ALLOW | ALLOW | ALLOW | ALLOW | List and export CSV/XLSX/PDF reports |
| Notifications | `notifications.view` | ALLOW | ALLOW | ALLOW | ALLOW | View channel status, delivery history, and own subscriptions |
| Notifications | `notifications.manage` | ALLOW | ALLOW | — | — | Edit org notification policies, retry failed queues, manual alert send |
| Notifications | `notifications.test` | ALLOW | ALLOW | — | — | Send administrator test messages / connectivity tests |
| Notifications | `telegram.manage_recipients` | ALLOW | ALLOW | — | — | Approve, reject, disable, enable, revoke Telegram recipients/tokens |
| Users | `users.view` | ALLOW | ALLOW | — | — | View employee directory, detail drawer, and sessions |
| Users | `users.create` | ALLOW | ALLOW | — | — | Create new employee accounts within hierarchy bounds |
| Users | `users.update` | ALLOW | ALLOW | — | — | Edit employee profile details (target rank rules enforced) |
| Users | `users.suspend` | ALLOW | ALLOW | — | — | Suspend, deactivate, reactivate accounts and revoke sessions |
| Users | `users.reset_password` | ALLOW | ALLOW | — | — | Issue temporary passwords, setup/reset tokens, force pwd change |
| Roles | `roles.view` | ALLOW | ALLOW | — | — | View role definitions and permission matrix |
| Roles | `roles.assign` | ALLOW | ALLOW | — | — | Assign permitted roles to non-privileged users |
| Roles | `roles.manage` | ALLOW | — | — | — | Create custom roles and edit non-`SUPER_ADMIN` role matrices |
| Audit | `audit.view` | ALLOW | ALLOW | — | — | View immutable security & account audit logs |
| System | `system_health.view` | ALLOW | ALLOW | ALLOW | ALLOW | View backend/DB/scheduler/provider health checks |
| System | `system_config.manage` | ALLOW | — | — | — | Modify protected application settings (`/settings/app`) |

**Totals**: `SUPER_ADMIN`: 24 | `SECURITY_ADMIN`: 22 | `SECURITY_ANALYST`: 10 | `VIEWER`: 7.

---

## 3. Custom Roles & Anti-Escalation Safeguards

1. Open **8. Role & Permissions** (`roles.view`).
2. Only **`SUPER_ADMIN`** (`roles.manage`) can:
   - Click **Create Custom Role** (`POST /api/v1/roles`) with a new uppercase identifier (e.g., `AUDIT_EXAMINER`) and an explicit subset of permissions.
   - Click **Edit Matrix** on `SECURITY_ADMIN`, `SECURITY_ANALYST`, `VIEWER`, or custom roles (`PUT /api/v1/roles/{role_name}/permissions`).
3. **Anti-escalation enforcement**:
   - No user can change their own role via `PATCH /api/v1/users/{id}`.
   - No user can grant permissions they do not personally hold.
   - Direct API calls to restricted endpoints return `HTTP 403 Forbidden` even if UI navigation were bypassed.
   - Telegram account linking binds tokens to the currently authenticated `current_user.id`; an employee cannot link or hijack another employee's recipient record.

