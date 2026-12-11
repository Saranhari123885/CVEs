"""Centralized Granular Permission-Based RBAC Definitions & Authorization Guardrails."""

from typing import Dict, List, Set

ALL_PERMISSIONS: List[Dict[str, str]] = [
    {"code": "dashboard.view", "category": "Dashboard", "description": "View security overview dashboard metrics and charts"},
    {"code": "inventory.view", "category": "Inventory", "description": "View technology inventory and import history"},
    {"code": "inventory.manage", "category": "Inventory", "description": "Import, update, and register inventory & OS profiles"},
    {"code": "cve.view", "category": "CVE Intelligence", "description": "View collected CVE records and advisories"},
    {"code": "cve.manage", "category": "CVE Intelligence", "description": "Configure CVE sources and trigger sync operations"},
    {"code": "findings.view", "category": "Findings & Alerts", "description": "View matched vulnerability findings and alerts"},
    {"code": "findings.investigate", "category": "Findings & Alerts", "description": "Acknowledge and investigate vulnerability alerts"},
    {"code": "findings.update_status", "category": "Findings & Alerts", "description": "Update finding verification and remediation status"},
    {"code": "reports.view", "category": "Reports", "description": "View and export PDF, Excel, and CSV reports"},
    {"code": "notifications.view", "category": "Notifications", "description": "View notification history and personal preferences"},
    {"code": "notifications.manage", "category": "Notifications", "description": "Configure notification channel policies and outbox"},
    {"code": "notifications.test", "category": "Notifications", "description": "Trigger static simulation test notifications"},
    {"code": "telegram.manage_recipients", "category": "Notifications", "description": "Approve, reject, disable, and revoke Telegram recipients"},
    {"code": "users.view", "category": "User Management", "description": "View employee accounts and login metadata"},
    {"code": "users.create", "category": "User Management", "description": "Create new employee accounts"},
    {"code": "users.update", "category": "User Management", "description": "Edit employee details"},
    {"code": "users.suspend", "category": "User Management", "description": "Suspend, deactivate, reactivate, or revoke sessions"},
    {"code": "users.reset_password", "category": "User Management", "description": "Reset employee passwords and issue setup links"},
    {"code": "roles.view", "category": "Role Management", "description": "View roles and permission matrix"},
    {"code": "roles.assign", "category": "Role Management", "description": "Assign permitted roles to employee accounts"},
    {"code": "roles.manage", "category": "Role Management", "description": "Create or modify custom roles and permissions"},
    {"code": "audit.view", "category": "Audit & Compliance", "description": "View immutable user and security audit logs"},
    {"code": "system_health.view", "category": "System", "description": "View system health, scheduler, and queue diagnostics"},
    {"code": "system_config.manage", "category": "System", "description": "Modify protected system configuration and thresholds"},
]

PERMISSION_CODES: Set[str] = {p["code"] for p in ALL_PERMISSIONS}

ROLE_HIERARCHY: Dict[str, int] = {
    "SUPER_ADMIN": 100,
    "SECURITY_ADMIN": 70,
    "SECURITY_ANALYST": 40,
    "VIEWER": 10,
}

ROLE_ALIASES: Dict[str, str] = {
    "Administrator": "SUPER_ADMIN",
    "SUPER_ADMIN": "SUPER_ADMIN",
    "SECURITY_ADMIN": "SECURITY_ADMIN",
    "Security Analyst": "SECURITY_ANALYST",
    "SECURITY_ANALYST": "SECURITY_ANALYST",
    "Read-only Auditor": "VIEWER",
    "VIEWER": "VIEWER",
}

DEFAULT_ROLE_DEFINITIONS: List[Dict[str, object]] = [
    {
        "name": "SUPER_ADMIN",
        "display_name": "Super Administrator",
        "description": "Full platform, user, role, notification, and system configuration authority.",
        "hierarchy_rank": 100,
        "is_system": True,
        "permissions": sorted(PERMISSION_CODES),
    },
    {
        "name": "SECURITY_ADMIN",
        "display_name": "Security Administrator",
        "description": "Manages vulnerability operations, notifications, and employee accounts (excluding SUPER_ADMIN and core system config).",
        "hierarchy_rank": 70,
        "is_system": True,
        "permissions": [
            "dashboard.view",
            "inventory.view",
            "inventory.manage",
            "cve.view",
            "cve.manage",
            "findings.view",
            "findings.investigate",
            "findings.update_status",
            "reports.view",
            "notifications.view",
            "notifications.manage",
            "notifications.test",
            "telegram.manage_recipients",
            "users.view",
            "users.create",
            "users.update",
            "users.suspend",
            "users.reset_password",
            "roles.view",
            "roles.assign",
            "audit.view",
            "system_health.view",
        ],
    },
    {
        "name": "SECURITY_ANALYST",
        "display_name": "Security Analyst",
        "description": "Investigates CVE matches, updates remediation status, imports inventory, and subscribes to personal alerts.",
        "hierarchy_rank": 40,
        "is_system": True,
        "permissions": [
            "dashboard.view",
            "inventory.view",
            "inventory.manage",
            "cve.view",
            "findings.view",
            "findings.investigate",
            "findings.update_status",
            "reports.view",
            "notifications.view",
            "system_health.view",
        ],
    },
    {
        "name": "VIEWER",
        "display_name": "Viewer (Read-Only)",
        "description": "Read-only access to permitted dashboard metrics, findings, CVE intelligence, and reports.",
        "hierarchy_rank": 10,
        "is_system": True,
        "permissions": [
            "dashboard.view",
            "inventory.view",
            "cve.view",
            "findings.view",
            "reports.view",
            "notifications.view",
            "system_health.view",
        ],
    },
]

DEFAULT_ROLE_PERMISSIONS_MAP: Dict[str, Set[str]] = {
    str(r["name"]): set(r["permissions"])  # type: ignore[arg-type]
    for r in DEFAULT_ROLE_DEFINITIONS
}


def normalize_role_name(role_name: str) -> str:
    cleaned = (role_name or "").strip()
    return ROLE_ALIASES.get(cleaned, cleaned)

