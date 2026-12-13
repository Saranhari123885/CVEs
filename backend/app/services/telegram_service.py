"""Official Telegram Bot API integration service, message formatting, and dispatch helpers."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import html
import logging
import re
import secrets
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from app.core.config import get_settings
from app.models.alerts import Alert
from app.models.cve import AffectedProduct, CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.system import ApplicationSetting
from app.models.telegram import NotificationDelivery, TelegramRecipient


logger = logging.getLogger(__name__)

TELEGRAM_MAX_MESSAGE_LENGTH = 4096
PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "Informational": 5}
PRIORITY_TO_SEVERITY = {
    "P1": "CRITICAL",
    "P2": "HIGH",
    "P3": "MEDIUM",
    "P4": "LOW",
    "Informational": "LOW",
}
DEFAULT_TELEGRAM_POLICY: Dict[str, Any] = {
    "severities": {
        "CRITICAL": True,
        "HIGH": True,
        "MEDIUM": False,
        "LOW": False,
    },
    "notify_on_escalation": True,
    "notify_on_status_change": True,
    "notify_resolved": False,
}

_BOT_TOKEN_PATTERN = re.compile(r"(https?://api\.telegram\.org/bot)[0-9]+:[A-Za-z0-9_-]+", re.IGNORECASE)
_RAW_BOT_TOKEN_PATTERN = re.compile(r"\b[0-9]{5,16}:[A-Za-z0-9_-]{20,}\b")
_CHAT_ID_PATTERN = re.compile(r"^-?\d{4,20}$")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def mask_chat_id(chat_id: Optional[str]) -> str:
    """Return a masked Telegram chat ID safe for UI/API display."""
    raw = (chat_id or "").strip()
    if not raw:
        return "****"
    if len(raw) <= 4:
        return "****"
    return f"***{raw[-4:]}"


def validate_chat_id(chat_id: str) -> str:
    """Validate Telegram numeric chat ID format (positive user ID or negative group/channel ID)."""
    cleaned = (chat_id or "").strip()
    if not _CHAT_ID_PATTERN.match(cleaned):
        raise ValueError("Invalid Telegram chat_id format. Expected numeric chat ID (e.g., 123456789).")
    return cleaned


def hash_link_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def generate_link_token() -> str:
    """Generate a URL-safe single-use linking token suitable for '/start <token>'."""
    return f"LINK_{secrets.token_urlsafe(18)}"


def sanitize_telegram_error(err: str, bot_token: str = "") -> str:
    """Redact bot tokens or secrets from error strings before storing or returning."""
    msg = str(err or "")
    if bot_token and bot_token.strip():
        msg = msg.replace(bot_token.strip(), "[REDACTED]")
    msg = _BOT_TOKEN_PATTERN.sub(r"\1[REDACTED]", msg)
    msg = _RAW_BOT_TOKEN_PATTERN.sub("[REDACTED_BOT_TOKEN]", msg)
    msg = re.sub(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[REDACTED]", msg, flags=re.IGNORECASE)
    return msg[:400]


_MD_V2_SPECIAL = re.compile(r"([_*\[\]()~`>#+\-=|{}.!\\])")


def escape_markdown_v2(val: Any) -> str:
    """Escape Telegram MarkdownV2 special characters safely."""
    return _MD_V2_SPECIAL.sub(r"\\\1", str(val))


def is_valid_dashboard_url(url: Optional[str]) -> bool:
    """Return True only if url is a syntactically valid http(s) URL without whitespace."""
    cleaned = (url or "").strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False
    parsed = urlparse(cleaned)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def format_detection_timestamp(dt: Optional[datetime], tz_name: str = "UTC") -> str:
    """Format timestamp consistently in configured application timezone."""
    base = dt or utcnow()
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    try:
        tz = ZoneInfo((tz_name or "UTC").strip())
    except Exception:
        tz = timezone.utc
    local_dt = base.astimezone(tz)
    return local_dt.strftime("%d-%b-%Y %H:%M:%S %Z")


def parse_cvss_vector_details(cvss_vector: Optional[str]) -> Dict[str, str]:
    """Extract Attack Vector and CIA impact from an actual CVSS vector string if present."""
    raw = (cvss_vector or "").strip()
    if not raw:
        return {"attack_vector": "Not available", "potential_impact": "Not available"}

    metrics: Dict[str, str] = {}
    for token in raw.split("/"):
        if ":" in token:
            k, v = token.split(":", 1)
            metrics[k.strip().upper()] = v.strip().upper()

    av_map = {"N": "Network", "A": "Adjacent Network", "L": "Local", "P": "Physical"}
    cia_map = {"H": "High", "L": "Low", "N": "None", "C": "Complete", "P": "Partial"}

    av = av_map.get(metrics.get("AV", ""), "Not available")
    c_val = cia_map.get(metrics.get("C", ""))
    i_val = cia_map.get(metrics.get("I", ""))
    a_val = cia_map.get(metrics.get("A", ""))
    if c_val and i_val and a_val:
        impact = f"Confidentiality: {c_val} / Integrity: {i_val} / Availability: {a_val}"
    else:
        impact = "Not available"
    return {"attack_vector": av, "potential_impact": impact}


def format_affected_product_ranges(ap: Optional[AffectedProduct]) -> Tuple[str, str]:
    """Derive human-readable affected version range and fixed version strictly from AffectedProduct."""
    if not ap:
        return "Not available", "Not available"
    bounds: List[str] = []
    if ap.version_start_including:
        bounds.append(f">= {ap.version_start_including}")
    if ap.version_start_excluding:
        bounds.append(f"> {ap.version_start_excluding}")
    if ap.version_end_excluding:
        bounds.append(f"< {ap.version_end_excluding}")
    if ap.version_end_including:
        bounds.append(f"<= {ap.version_end_including}")
    range_str = ", ".join(bounds) if bounds else "Not available"
    fixed_str = (ap.fixed_version or "").strip() or (
        f"Upgrade to >= {ap.version_end_excluding}" if ap.version_end_excluding else "Not available"
    )
    return range_str, fixed_str


def extract_reference_urls(cve_id: str, refs: Optional[list], is_kev: bool) -> Dict[str, str]:
    """Extract verified NVD, advisory, and CISA KEV reference URLs."""
    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id.upper().startswith("CVE-") else "Not available"
    advisory_url = "Not available"
    for item in refs or []:
        u = str(item or "").strip()
        if u.startswith(("http://", "https://")) and "nvd.nist.gov" not in u and "cisa.gov/known-exploited" not in u:
            advisory_url = u
            break
    if advisory_url == "Not available" and refs:
        first_u = str(refs[0] or "").strip()
        if first_u.startswith(("http://", "https://")):
            advisory_url = first_u
    kev_url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" if is_kev else "Not applicable"
    return {"nvd": nvd_url, "advisory": advisory_url, "kev": kev_url}


def format_telegram_cve_alert(
    *,
    alert_uid: str,
    cve_id: str,
    package_name: str,
    severity: Optional[str],
    cvss_score: Optional[float],
    is_kev: Optional[bool],
    match_classification: str,
    priority_level: str,
    short_summary: Optional[str],
    recommended_action: Optional[str],
    dashboard_url: Optional[str],
    trigger_reason: str = "NEW_MATCH",
    vulnerability_name: Optional[str] = None,
    cvss_version: Optional[str] = None,
    cvss_vector: Optional[str] = None,
    cvss_details: Optional[Dict[str, Any]] = None,
    ecosystem: Optional[str] = None,
    installed_version: Optional[str] = None,
    version_status: Optional[str] = None,
    affected_range: Optional[str] = None,
    fixed_version: Optional[str] = None,
    cwe_id: Optional[str] = None,
    exploitation_status: Optional[str] = None,
    epss_score: Optional[float] = None,
    kev_due_date: Optional[str] = None,
    kev_ransomware_use: Optional[str] = None,
    risk_score: Optional[float] = None,
    risk_label: Optional[str] = None,
    references_list: Optional[list] = None,
    finding_status: Optional[str] = None,
    detected_at: Optional[datetime] = None,
    timezone_name: Optional[str] = None,
    parse_mode: Optional[str] = None,
) -> str:
    """Format a structured, readable SecOps CVE alert bounded to 4096 characters.

    Uses verified database fields only; never invents missing metrics or exposes
    internal hostnames, private IP addresses, credentials, or complete inventories.
    """
    settings = get_settings()
    mode = (parse_mode or settings.TELEGRAM_PARSE_MODE or "HTML").strip()
    is_md2 = mode.lower() in ("markdownv2", "markdown")
    tz = (timezone_name or settings.NOTIFICATION_TIMEZONE or "UTC").strip()

    def _fmt(val: Any) -> str:
        return escape_markdown_v2(val) if is_md2 else html.escape(str(val), quote=False)

    def _bold(label: str) -> str:
        return f"*{escape_markdown_v2(label)}*" if is_md2 else f"<b>{html.escape(label, quote=False)}</b>"

    def _code(val: str) -> str:
        if is_md2:
            cleaned = str(val).replace("\\", "\\\\").replace("`", "\\`")
            return f"`{cleaned}`"
        return f"<code>{html.escape(str(val), quote=False)}</code>"

    sev_display = (severity or PRIORITY_TO_SEVERITY.get(priority_level, "UNKNOWN")).upper()
    vuln_name = (vulnerability_name or "").strip() or "Not available"
    cvss_str = f"{cvss_score:.1f}" if cvss_score is not None else "Not available"
    cvss_ver_str = (cvss_version or "").strip() or "Not available"
    if isinstance(cvss_details, dict) and len(cvss_details) > 1 and cvss_score is not None:
        extras = []
        for ver_k in ("4.0", "3.1", "3.0", "2.0"):
            if ver_k == cvss_version:
                continue
            ent = cvss_details.get(ver_k)
            if isinstance(ent, dict) and ent.get("score") is not None:
                extras.append(f"v{ver_k}: {ent['score']} {ent.get('severity', '')}".strip())
        if extras:
            cvss_str = f"{cvss_str} (also {', '.join(extras)})"

    eco_str = (ecosystem or "").strip() or "Unknown"
    if not installed_version or version_status in ("UNKNOWN", "IMPORTED_NAME_ONLY") or installed_version.upper() == "UNKNOWN":
        inst_ver_str = "UNKNOWN"
    else:
        inst_ver_str = installed_version.strip()

    range_str = (affected_range or "").strip() or "Not available"
    fixed_str = (fixed_version or "").strip() or "Not available"
    cwe_str = (cwe_id or "").strip() or "Not available"

    vec_info = parse_cvss_vector_details(cvss_vector)
    attack_vector = vec_info["attack_vector"]
    potential_impact = vec_info["potential_impact"]

    if is_kev is True:
        kev_str = "YES"
        exploit_parts = ["Confirmed in CISA KEV"]
        if kev_due_date:
            exploit_parts.append(f"Due: {kev_due_date}")
        if kev_ransomware_use and kev_ransomware_use != "Unknown":
            exploit_parts.append(f"Ransomware: {kev_ransomware_use}")
        known_exploit_str = " | ".join(exploit_parts)
    elif is_kev is False:
        kev_str = "NO"
        if exploitation_status == "POC_PUBLIC":
            known_exploit_str = "Public PoC reported (not in CISA KEV)"
        else:
            known_exploit_str = "Not confirmed by integrated sources"
    else:
        kev_str = "UNKNOWN"
        known_exploit_str = "Unknown"

    if exploitation_status and exploitation_status != "UNKNOWN":
        exploitability_str = exploitation_status
    else:
        exploitability_str = "Unknown"
    if epss_score is not None:
        exploitability_str = f"{exploitability_str} (EPSS: {epss_score:.3f})"

    class_note = (
        "CONFIRMED_AFFECTED (Verified version/OS match)"
        if match_classification == "CONFIRMED_AFFECTED"
        else "POTENTIAL_MATCH (Installed version or OS unverified)"
    )
    risk_lvl_str = f"{(risk_label or sev_display)}" + (f" (Score: {risk_score:.1f})" if risk_score is not None else "")
    prio_str = f"{priority_level} | {class_note}"

    refs = extract_reference_urls(cve_id, references_list, bool(is_kev))
    ts_str = format_detection_timestamp(detected_at, tz)
    status_str = f"{match_classification} / {(finding_status or 'OPEN')}"

    clean_dash_url = (dashboard_url or "").strip()
    has_valid_url = is_valid_dashboard_url(clean_dash_url)
    finding_url = f"{clean_dash_url.rstrip('/')}/?section=alerts&alert={alert_uid}" if has_valid_url else ""

    action_line = (recommended_action or "").strip()

    def _assemble(desc_text: str) -> str:
        parts: List[str] = [
            f"🚨 {_bold('TECHSTACK CVE WATCH — SECURITY ALERT')}",
            "",
            _bold("1. Vulnerability Information"),
            f"- CVE ID: {_code(cve_id)}",
            f"- Vulnerability Name: {_fmt(vuln_name)}",
            f"- Severity: {_bold(sev_display)}",
            f"- CVSS Score: {_fmt(cvss_str)}",
            f"- CVSS Version: {_fmt(cvss_ver_str)}",
            "",
            _bold("2. Affected Technology"),
            f"- Technology / Package: {_fmt(package_name)}",
            f"- Ecosystem: {_fmt(eco_str)}",
            f"- Installed Version: {_fmt(inst_ver_str)}",
            f"- Affected Version Range: {_fmt(range_str)}",
            f"- Fixed Version: {_fmt(fixed_str)}",
            "",
            _bold("3. Vulnerability Details"),
            f"- Description: {_fmt(desc_text)}",
            f"- Vulnerability Type: {_fmt(cwe_str)}",
            f"- Attack Vector: {_fmt(attack_vector)}",
            f"- Exploitability: {_fmt(exploitability_str)}",
            f"- CISA KEV Status: {_fmt(kev_str)}",
            f"- Known Exploitation: {_fmt(known_exploit_str)}",
            "",
            _bold("4. Risk and Priority"),
            f"- Risk Level: {_fmt(risk_lvl_str)}",
            f"- Potential Impact: {_fmt(potential_impact)}",
            f"- Recommended Priority: {_fmt(prio_str)}",
            "",
            _bold("5. Recommended Actions"),
            "- Review the affected technology.",
            "- Verify the installed version and exposure.",
            "- Check the vendor security advisory.",
            "- Upgrade or apply the vendor-recommended mitigation where applicable.",
            "- Record remediation status in the application.",
        ]
        if action_line:
            parts.append(f"- Specific Guidance: {_fmt(action_line)}")
        parts.extend(
            [
                "",
                _bold("6. References"),
                f"- NVD: {_fmt(refs['nvd'])}",
                f"- Vendor Advisory: {_fmt(refs['advisory'])}",
                f"- CISA KEV: {_fmt(refs['kev'])}",
                "",
                _bold("Detection Information"),
                f"- Detection Time: {_fmt(ts_str)}",
                f"- Alert ID: {_code(alert_uid)}",
                f"- Finding Status: {_fmt(status_str)}",
                "- Source: TechStack CVE Watch",
            ]
        )
        if trigger_reason and trigger_reason != "NEW_MATCH":
            parts.append(f"- Trigger Reason: {_fmt(trigger_reason)}")
        parts.append("")
        if has_valid_url:
            if is_md2:
                parts.append(f"Open the TechStack CVE Watch dashboard: {_fmt(finding_url)}")
            else:
                safe_href = html.escape(finding_url, quote=True)
                parts.append(f'<a href="{safe_href}">Open TechStack CVE Watch Dashboard</a>')
        else:
            parts.append("Open the TechStack CVE Watch internal dashboard for complete details.")
        return "\n".join(parts)

    raw_desc = " ".join((short_summary or "").split()) or "Not available"
    envelope_len = len(_assemble(""))
    budget = TELEGRAM_MAX_MESSAGE_LENGTH - envelope_len - 80
    if budget < 60:
        budget = 60

    if len(raw_desc) > budget:
        desc_candidate = raw_desc[:budget].rsplit(" ", 1)[0].rstrip() + "... (open dashboard for full description)"
    else:
        desc_candidate = raw_desc

    rendered = _assemble(desc_candidate)
    # Iteratively shrink description if escaping expanded length over 4096.
    while len(rendered) > TELEGRAM_MAX_MESSAGE_LENGTH and len(desc_candidate) > 40:
        desc_candidate = desc_candidate[: max(20, len(desc_candidate) - 80)].rstrip() + "... (see dashboard)"
        rendered = _assemble(desc_candidate)

    if len(rendered) > TELEGRAM_MAX_MESSAGE_LENGTH:
        # Concise emergency fallback retaining critical alert identity without cutting markup tags
        concise_lines = [
            f"🚨 {_bold('TECHSTACK CVE WATCH — SECURITY ALERT')}",
            f"- CVE ID: {_code(cve_id)} | Severity: {_bold(sev_display)} | CVSS: {_fmt(cvss_str)}",
            f"- Technology: {_fmt(package_name)} | Installed Version: {_fmt(inst_ver_str)}",
            f"- Classification: {_fmt(class_note)} | Priority: {_fmt(priority_level)}",
            f"- Alert ID: {_code(alert_uid)} | Detection Time: {_fmt(ts_str)}",
        ]
        if has_valid_url:
            concise_lines.append(f"- Dashboard: {_fmt(finding_url)}")
        candidate = "\n".join(concise_lines)
        if len(candidate) > TELEGRAM_MAX_MESSAGE_LENGTH:
            rendered = "\n".join(concise_lines[:3])
        else:
            rendered = candidate

    return rendered


def build_telegram_cve_alert_from_models(
    db: Session,
    *,
    alert: Alert,
    cve: Optional[CVE],
    tech: Optional[Technology],
    ra: Optional[RiskAssessment],
    match: Optional[TechnologyCVEMatch] = None,
    trigger_reason: Optional[str] = None,
    parse_mode: Optional[str] = None,
) -> str:
    """Construct the structured Telegram CVE alert directly from verified ORM models."""
    settings = get_settings()
    payload = alert.summary_payload or {}

    ap: Optional[AffectedProduct] = None
    if match and match.affected_product_id:
        ap = db.get(AffectedProduct, match.affected_product_id)
    if ap is None and cve:
        ap = db.scalar(select(AffectedProduct).where(AffectedProduct.cve_pk == cve.id).limit(1))

    affected_range, fixed_version = format_affected_product_ranges(ap)
    ecosystem = (
        (tech.package_ecosystem if tech and tech.package_ecosystem != "UNKNOWN" else None)
        or (ap.ecosystem if ap and ap.ecosystem != "UNKNOWN" else None)
        or "Unknown"
    )

    return format_telegram_cve_alert(
        alert_uid=alert.alert_uid,
        cve_id=alert.cve_id,
        package_name=tech.original_name if tech else alert.technology_name,
        severity=(cve.severity if cve else payload.get("severity")),
        cvss_score=(cve.cvss_score if cve else payload.get("cvss_score")),
        is_kev=cve.is_kev if cve is not None else alert.is_kev,
        match_classification=alert.match_classification,
        priority_level=ra.priority_level if ra else alert.priority_level,
        short_summary=(cve.description or cve.title) if cve else payload.get("rationale"),
        recommended_action=payload.get("recommended_action"),
        dashboard_url=settings.DASHBOARD_PUBLIC_URL,
        trigger_reason=trigger_reason or alert.trigger_reason,
        vulnerability_name=(cve.title if cve else None),
        cvss_version=(cve.cvss_version if cve else payload.get("cvss_version")),
        cvss_vector=(cve.cvss_vector if cve else None),
        cvss_details=(cve.cvss_details_json if cve else payload.get("cvss_details")),
        ecosystem=ecosystem,
        installed_version=(tech.installed_version if tech else None),
        version_status=(tech.version_status if tech else payload.get("version_verification_status")),
        affected_range=affected_range,
        fixed_version=fixed_version,
        cwe_id=(cve.cwe_id if cve else None),
        exploitation_status=(cve.exploitation_status if cve else None),
        epss_score=(cve.epss_score if cve else payload.get("epss_score")),
        kev_due_date=(cve.kev_due_date if cve else None),
        kev_ransomware_use=(cve.kev_ransomware_use if cve else None),
        risk_score=(ra.risk_score if ra else payload.get("risk_score")),
        risk_label=(ra.priority_label if ra else None),
        references_list=(cve.references_json if cve else None),
        finding_status=alert.status,
        detected_at=alert.created_at,
        timezone_name=settings.NOTIFICATION_TIMEZONE,
        parse_mode=parse_mode,
    )


def format_telegram_test_message(
    requested_by: str,
    dashboard_url: str,
    ref_id: str,
    *,
    parse_mode: Optional[str] = None,
    timezone_name: Optional[str] = None,
) -> str:
    """Format an explicit Static Simulation notification clearly separated from real CVE alerts."""
    settings = get_settings()
    mode = (parse_mode or settings.TELEGRAM_PARSE_MODE or "HTML").strip()
    is_md2 = mode.lower() in ("markdownv2", "markdown")
    tz = (timezone_name or settings.NOTIFICATION_TIMEZONE or "UTC").strip()
    ts_str = format_detection_timestamp(utcnow(), tz)

    def _fmt(val: Any) -> str:
        return escape_markdown_v2(val) if is_md2 else html.escape(str(val), quote=False)

    def _bold(label: str) -> str:
        return f"*{escape_markdown_v2(label)}*" if is_md2 else f"<b>{html.escape(label, quote=False)}</b>"

    def _code(val: str) -> str:
        if is_md2:
            cleaned = str(val).replace("\\", "\\\\").replace("`", "\\`")
            return f"`{cleaned}`"
        return f"<code>{html.escape(str(val), quote=False)}</code>"

    lines = [
        f"🧪 {_bold('TECHSTACK CVE WATCH — TEST NOTIFICATION')}",
        "",
        "Your notification channel is working successfully.",
        "",
        f"- Notification Type: {_bold('STATIC SIMULATION')}",
        "- Channel: Telegram",
        "- Status: Submitted to Telegram Bot API",
        "- Purpose: Testing notification connectivity",
        f"- Generated At: {_fmt(ts_str)}",
        f"- Test ID: {_code(ref_id)}",
        f"- Initiated By: {_fmt(requested_by)}",
    ]
    if is_valid_dashboard_url(dashboard_url):
        lines.append(f"- Dashboard: {_fmt(dashboard_url.strip())}")
    lines.extend([
        "",
        "This is a test notification only.",
        "No actual vulnerability was detected.",
    ])
    return "\n".join(lines)


@dataclass
class TelegramConnectionResult:
    ok: bool
    bot_username: Optional[str] = None
    bot_id: Optional[int] = None
    first_name: Optional[str] = None
    error_message: Optional[str] = None
    checked_at: Optional[datetime] = None


@dataclass
class TelegramSendResult:
    success: bool
    delivery_status: str  # ACCEPTED, FAILED, RETRY_PENDING
    provider_message_id: Optional[str] = None
    error_message: Optional[str] = None
    attempts: int = 1
    retryable: bool = False
    retry_after_seconds: Optional[int] = None


@dataclass
class TelegramUpdatesResult:
    ok: bool
    updates: List[Dict[str, Any]]
    error_message: Optional[str] = None


class TelegramBotClient:
    """Official Telegram Bot API client powered by HTTPX (no browser or unofficial automation)."""

    def __init__(
        self,
        *,
        enabled: Optional[bool] = None,
        bot_token: Optional[str] = None,
        parse_mode: Optional[str] = None,
        max_retries: Optional[int] = None,
        api_base_url: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        transport: Optional[httpx.BaseTransport] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        settings = get_settings()
        self.enabled = settings.TELEGRAM_ENABLED if enabled is None else enabled
        self.bot_token = (settings.TELEGRAM_BOT_TOKEN if bot_token is None else bot_token).strip()
        self.parse_mode = settings.TELEGRAM_PARSE_MODE if parse_mode is None else parse_mode
        self.max_retries = max(1, settings.TELEGRAM_MAX_RETRIES if max_retries is None else max_retries)
        self.api_base_url = (settings.TELEGRAM_API_BASE_URL if api_base_url is None else api_base_url).rstrip("/")
        self.timeout_seconds = timeout_seconds if timeout_seconds is not None else min(settings.HTTP_TIMEOUT_SECONDS, 15)
        self.transport = transport
        self.sleep_fn = sleep_fn or time.sleep

    def _build_url(self, method: str) -> str:
        return f"{self.api_base_url}/bot{self.bot_token}/{method}"

    def _client(self) -> httpx.Client:
        kwargs: Dict[str, Any] = {"timeout": float(self.timeout_seconds)}
        if self.transport is not None:
            kwargs["transport"] = self.transport
        return httpx.Client(**kwargs)

    def get_me(self) -> TelegramConnectionResult:
        """Verify bot token validity and connectivity using Telegram Bot API getMe."""
        checked_at = utcnow()
        if not self.enabled:
            return TelegramConnectionResult(
                ok=False,
                error_message="Telegram integration is disabled (TELEGRAM_ENABLED=false).",
                checked_at=checked_at,
            )
        if not self.bot_token:
            return TelegramConnectionResult(
                ok=False,
                error_message="TELEGRAM_BOT_TOKEN is not configured.",
                checked_at=checked_at,
            )

        try:
            with self._client() as client:
                resp = client.get(self._build_url("getMe"))
            data = resp.json() if resp.content else {}
            if resp.status_code == 200 and data.get("ok") is True:
                bot = data.get("result") or {}
                return TelegramConnectionResult(
                    ok=True,
                    bot_username=bot.get("username"),
                    bot_id=bot.get("id"),
                    first_name=bot.get("first_name"),
                    checked_at=checked_at,
                )
            desc = sanitize_telegram_error(data.get("description") or f"HTTP {resp.status_code}", self.bot_token)
            if resp.status_code in (401, 404):
                desc = f"Invalid or revoked Telegram bot token ({desc})."
            return TelegramConnectionResult(ok=False, error_message=desc, checked_at=checked_at)
        except httpx.TimeoutException as exc:
            return TelegramConnectionResult(
                ok=False,
                error_message=sanitize_telegram_error(f"Telegram getMe request timed out: {exc}", self.bot_token),
                checked_at=checked_at,
            )
        except Exception as exc:
            return TelegramConnectionResult(
                ok=False,
                error_message=sanitize_telegram_error(f"Telegram getMe connection error: {exc}", self.bot_token),
                checked_at=checked_at,
            )

    def get_updates(self, offset: Optional[int] = None, limit: int = 50) -> TelegramUpdatesResult:
        """Fetch recent updates from Telegram Bot API getUpdates for /start token linking."""
        if not self.enabled or not self.bot_token:
            return TelegramUpdatesResult(
                ok=False,
                updates=[],
                error_message="Telegram bot is disabled or token is missing.",
            )
        params: Dict[str, Any] = {"limit": max(1, min(limit, 100)), "timeout": 0}
        if offset is not None:
            params["offset"] = offset
        try:
            with self._client() as client:
                resp = client.get(self._build_url("getUpdates"), params=params)
            data = resp.json() if resp.content else {}
            if resp.status_code == 200 and data.get("ok") is True:
                return TelegramUpdatesResult(ok=True, updates=list(data.get("result") or []))
            desc = sanitize_telegram_error(data.get("description") or f"HTTP {resp.status_code}", self.bot_token)
            return TelegramUpdatesResult(ok=False, updates=[], error_message=desc)
        except Exception as exc:
            return TelegramUpdatesResult(
                ok=False,
                updates=[],
                error_message=sanitize_telegram_error(f"Telegram getUpdates failed: {exc}", self.bot_token),
            )

    def send_message(self, chat_id: str, text: str, parse_mode: Optional[str] = None) -> TelegramSendResult:
        """Send an official Telegram sendMessage request with bounded retries and safe error handling."""
        if not self.enabled:
            return TelegramSendResult(
                success=False,
                delivery_status="FAILED",
                error_message="Telegram notifications are disabled (TELEGRAM_ENABLED=false).",
                attempts=0,
                retryable=False,
            )
        if not self.bot_token:
            return TelegramSendResult(
                success=False,
                delivery_status="FAILED",
                error_message="TELEGRAM_BOT_TOKEN is missing.",
                attempts=0,
                retryable=False,
            )
        try:
            clean_chat_id = validate_chat_id(chat_id)
        except ValueError as exc:
            return TelegramSendResult(
                success=False,
                delivery_status="FAILED",
                error_message=str(exc),
                attempts=0,
                retryable=False,
            )

        body_text = text[:TELEGRAM_MAX_MESSAGE_LENGTH]
        effective_parse_mode = parse_mode or self.parse_mode
        if effective_parse_mode.lower() == "markdown":
            effective_parse_mode = "MarkdownV2"
        payload: Dict[str, Any] = {
            "chat_id": clean_chat_id,
            "text": body_text,
            "parse_mode": effective_parse_mode,
            "disable_web_page_preview": True,
        }

        last_error = "Unknown Telegram error"
        last_retry_after: Optional[int] = None

        for attempt in range(1, self.max_retries + 1):
            try:
                with self._client() as client:
                    resp = client.post(self._build_url("sendMessage"), json=payload)
                try:
                    data = resp.json() if resp.content else {}
                except Exception:
                    data = {}

                if resp.status_code == 200 and data.get("ok") is True:
                    result = data.get("result") or {}
                    msg_id = result.get("message_id")
                    return TelegramSendResult(
                        success=True,
                        delivery_status="ACCEPTED",
                        provider_message_id=str(msg_id) if msg_id is not None else None,
                        attempts=attempt,
                        retryable=False,
                    )

                desc = str(data.get("description") or f"HTTP {resp.status_code}")

                # HTTP 429 rate limit: honor parameters.retry_after
                if resp.status_code == 429:
                    params = data.get("parameters") or {}
                    retry_after = int(params.get("retry_after") or 5)
                    retry_after = max(1, min(retry_after, 120))
                    last_retry_after = retry_after
                    last_error = sanitize_telegram_error(
                        f"Rate limited by Telegram (HTTP 429, retry_after={retry_after}s): {desc}",
                        self.bot_token,
                    )
                    if attempt < self.max_retries:
                        self.sleep_fn(float(retry_after))
                        continue
                    return TelegramSendResult(
                        success=False,
                        delivery_status="RETRY_PENDING",
                        error_message=last_error,
                        attempts=attempt,
                        retryable=True,
                        retry_after_seconds=retry_after,
                    )

                # Non-retryable client/configuration/user-state errors
                if resp.status_code in (400, 401, 403, 404):
                    low = desc.lower()
                    if resp.status_code in (401, 404) and "chat not found" not in low:
                        msg = f"Invalid or unauthorized Telegram bot token (HTTP {resp.status_code})."
                    elif resp.status_code == 403:
                        msg = f"Telegram delivery forbidden (HTTP 403): {desc}. Recipient must open the bot and press /start or unblock it."
                    elif "can't parse entities" in low:
                        msg = f"Invalid Telegram message formatting ({effective_parse_mode}): {desc}"
                    elif "chat not found" in low or "chat_id" in low:
                        msg = f"Invalid or unknown Telegram chat_id: {desc}"
                    else:
                        msg = f"Telegram rejected message (HTTP {resp.status_code}): {desc}"
                    return TelegramSendResult(
                        success=False,
                        delivery_status="FAILED",
                        error_message=sanitize_telegram_error(msg, self.bot_token),
                        attempts=attempt,
                        retryable=False,
                    )

                # Transient 5xx or unexpected server responses
                last_error = sanitize_telegram_error(
                    f"Telegram API error HTTP {resp.status_code}: {desc}",
                    self.bot_token,
                )
            except httpx.TimeoutException as exc:
                last_error = sanitize_telegram_error(f"Telegram API timeout: {exc}", self.bot_token)
            except httpx.RequestError as exc:
                last_error = sanitize_telegram_error(f"Telegram network error: {exc}", self.bot_token)
            except Exception as exc:
                last_error = sanitize_telegram_error(f"Unexpected Telegram error: {exc}", self.bot_token)

            if attempt < self.max_retries:
                self.sleep_fn(float(min(2 ** (attempt - 1), 8)))

        return TelegramSendResult(
            success=False,
            delivery_status="RETRY_PENDING",
            error_message=last_error,
            attempts=self.max_retries,
            retryable=True,
            retry_after_seconds=last_retry_after or 300,
        )


def get_telegram_policy(db: Session) -> Dict[str, Any]:
    """Load persisted Telegram severity & trigger policy merged with safe defaults."""
    setting = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_policy"))
    raw = (setting.value_json if setting and isinstance(setting.value_json, dict) else {}) or {}
    sev_defaults = dict(DEFAULT_TELEGRAM_POLICY["severities"])
    sev_custom = raw.get("severities")
    if isinstance(sev_custom, dict):
        for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if k in sev_custom:
                sev_defaults[k] = bool(sev_custom[k])
    return {
        "severities": sev_defaults,
        "notify_on_escalation": bool(raw.get("notify_on_escalation", DEFAULT_TELEGRAM_POLICY["notify_on_escalation"])),
        "notify_on_status_change": bool(
            raw.get("notify_on_status_change", DEFAULT_TELEGRAM_POLICY["notify_on_status_change"])
        ),
        "notify_resolved": bool(raw.get("notify_resolved", DEFAULT_TELEGRAM_POLICY["notify_resolved"])),
    }


def record_telegram_status_snapshot(db: Session, conn_res: TelegramConnectionResult) -> None:
    """Persist non-sensitive bot connectivity metadata for Admin Dashboard display."""
    existing = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_runtime_meta"))
    payload = {
        "last_checked_at": (conn_res.checked_at or utcnow()).isoformat(),
        "connection_ok": conn_res.ok,
        "bot_username": conn_res.bot_username,
        "bot_id": conn_res.bot_id,
        "last_error": conn_res.error_message,
    }
    if conn_res.ok:
        payload["last_success_at"] = payload["last_checked_at"]
    elif existing and isinstance(existing.value_json, dict) and existing.value_json.get("last_success_at"):
        payload["last_success_at"] = existing.value_json.get("last_success_at")

    if existing:
        existing.value_json = payload
        existing.updated_by = "telegram_service"
    else:
        db.add(ApplicationSetting(key="telegram_runtime_meta", value_json=payload, updated_by="telegram_service"))


def is_alert_eligible_for_telegram(
    *,
    alert: Alert,
    severity: Optional[str],
    policy: Dict[str, Any],
) -> Tuple[bool, str]:
    """Evaluate severity and alert lifecycle rules before sending to Telegram."""
    if alert.status == "RESOLVED" and not policy.get("notify_resolved", False):
        return False, "Resolved alerts disabled by policy"
    if alert.match_classification not in ("CONFIRMED_AFFECTED", "POTENTIAL_MATCH"):
        return False, "Informational/unconfirmed match classification skipped"

    sev_key = (severity or PRIORITY_TO_SEVERITY.get(alert.priority_level, "HIGH")).upper()
    if sev_key not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        sev_key = PRIORITY_TO_SEVERITY.get(alert.priority_level, "HIGH")

    if not policy["severities"].get(sev_key, False):
        return False, f"Severity {sev_key} disabled by Telegram policy"

    return True, "Eligible"


def dispatch_telegram_for_alerts(
    db: Session,
    alert_bundles: Sequence[Tuple[Alert, CVE, Technology, RiskAssessment]],
    client: Optional[TelegramBotClient] = None,
) -> Dict[str, int]:
    """Send deduplicated Telegram notifications for eligible alerts to approved active recipients."""
    stats = {
        "telegram_sent": 0,
        "telegram_failed": 0,
        "telegram_retry_pending": 0,
        "telegram_skipped_policy": 0,
        "telegram_skipped_dedup": 0,
    }
    if not alert_bundles:
        return stats

    tg_client = client or TelegramBotClient()
    if not tg_client.enabled:
        return stats

    policy = get_telegram_policy(db)

    recipients = db.scalars(
        select(TelegramRecipient).where(
            TelegramRecipient.status == "APPROVED",
            TelegramRecipient.is_active == True,  # noqa: E712
        )
    ).all()
    if not recipients:
        return stats

    for alert, cve, tech, ra in alert_bundles:
        eligible, _reason = is_alert_eligible_for_telegram(alert=alert, severity=cve.severity, policy=policy)
        if not eligible:
            stats["telegram_skipped_policy"] += 1
            continue

        rendered = build_telegram_cve_alert_from_models(
            db,
            alert=alert,
            cve=cve,
            tech=tech,
            ra=ra,
            trigger_reason=alert.trigger_reason,
            parse_mode=tg_client.parse_mode,
        )

        for rec in recipients:
            if PRIORITY_RANK.get(ra.priority_level, 5) > PRIORITY_RANK.get(rec.min_priority, 2):
                continue

            dedupe_key = f"telegram:{alert.id}:{rec.id}"
            existing_delivery = db.scalar(
                select(NotificationDelivery.id).where(NotificationDelivery.dedupe_key == dedupe_key)
            )
            if existing_delivery is not None:
                stats["telegram_skipped_dedup"] += 1
                continue

            now = utcnow()
            delivery = NotificationDelivery(
                alert_id=alert.id,
                recipient_id=rec.id,
                channel="TELEGRAM",
                dedupe_key=dedupe_key,
                cve_id=cve.cve_id,
                severity_label=f"{ra.priority_level} ({(cve.severity or 'HIGH').upper()})",
                status="PROCESSING",
                attempt_count=0,
                rendered_message=rendered,
                status_history=[
                    {"status": "PENDING", "at": now.isoformat()},
                    {"status": "PROCESSING", "at": now.isoformat()},
                ],
            )
            db.add(delivery)
            db.flush()

            try:
                res = tg_client.send_message(rec.telegram_chat_id, rendered)
                done_at = utcnow()
                hist = list(delivery.status_history or [])
                delivery.attempt_count = res.attempts
                delivery.status = res.delivery_status
                if res.success:
                    delivery.provider_message_id = res.provider_message_id
                    delivery.error_message = None
                    delivery.sent_at = done_at
                    stats["telegram_sent"] += 1
                else:
                    delivery.error_message = res.error_message
                    if res.delivery_status == "RETRY_PENDING":
                        delay = res.retry_after_seconds or 300
                        delivery.next_retry_at = done_at + timedelta(seconds=delay)
                        stats["telegram_retry_pending"] += 1
                    else:
                        stats["telegram_failed"] += 1
                hist.append({"status": res.delivery_status, "at": done_at.isoformat()})
                delivery.status_history = hist
                db.flush()
            except Exception as exc:
                # Isolate recipient failures so remaining approved recipients still receive alerts.
                err_at = utcnow()
                delivery.status = "FAILED"
                delivery.attempt_count = max(1, delivery.attempt_count)
                delivery.error_message = sanitize_telegram_error(str(exc), tg_client.bot_token)
                hist = list(delivery.status_history or [])
                hist.append({"status": "FAILED", "at": err_at.isoformat()})
                delivery.status_history = hist
                stats["telegram_failed"] += 1
                db.flush()

    return stats


def retry_pending_telegram_deliveries(
    db: Session,
    client: Optional[TelegramBotClient] = None,
    *,
    force_all: bool = False,
    max_total_attempts: int = 5,
) -> Dict[str, int]:
    """Retry eligible RETRY_PENDING Telegram deliveries without duplicating ACCEPTED deliveries."""
    tg_client = client or TelegramBotClient()
    stats = {"retried": 0, "accepted": 0, "failed": 0, "still_pending": 0}
    if not tg_client.enabled:
        return stats

    now = utcnow()
    query = select(NotificationDelivery).where(
        NotificationDelivery.channel == "TELEGRAM",
        NotificationDelivery.is_test == False,  # noqa: E712
        NotificationDelivery.status == "RETRY_PENDING",
    )
    deliveries = db.scalars(query).all()
    if not deliveries:
        return stats

    rec_map = {
        r.id: r
        for r in db.scalars(
            select(TelegramRecipient).where(
                TelegramRecipient.status == "APPROVED",
                TelegramRecipient.is_active == True,  # noqa: E712
            )
        ).all()
    }

    for item in deliveries:
        if item.attempt_count >= max_total_attempts:
            item.status = "FAILED"
            item.next_retry_at = None
            hist = list(item.status_history or [])
            hist.append({"status": "FAILED", "reason": "max_attempts_exhausted", "at": now.isoformat()})
            item.status_history = hist
            stats["failed"] += 1
            continue
        if not force_all and item.next_retry_at is not None:
            nr = item.next_retry_at if item.next_retry_at.tzinfo else item.next_retry_at.replace(tzinfo=timezone.utc)
            if nr > now:
                continue
        rec = rec_map.get(item.recipient_id) if item.recipient_id is not None else None
        if not rec:
            item.status = "FAILED"
            item.next_retry_at = None
            item.error_message = "Recipient is no longer approved or active."
            stats["failed"] += 1
            continue

        stats["retried"] += 1
        res = tg_client.send_message(rec.telegram_chat_id, item.rendered_message)
        done_at = utcnow()
        item.attempt_count += res.attempts
        hist = list(item.status_history or [])
        if res.success:
            item.status = res.delivery_status
            item.provider_message_id = res.provider_message_id
            item.error_message = None
            item.next_retry_at = None
            item.sent_at = done_at
            stats["accepted"] += 1
            hist.append({"status": res.delivery_status, "at": done_at.isoformat()})
        else:
            item.error_message = res.error_message
            if res.delivery_status == "RETRY_PENDING" and item.attempt_count < max_total_attempts:
                backoff_s = min(60 * (2 ** max(0, item.attempt_count - 1)), 3600)
                delay = max(res.retry_after_seconds or 0, backoff_s)
                item.status = "RETRY_PENDING"
                item.next_retry_at = done_at + timedelta(seconds=delay)
                stats["still_pending"] += 1
                hist.append({"status": "RETRY_PENDING", "at": done_at.isoformat()})
            else:
                item.status = "FAILED"
                item.next_retry_at = None
                stats["failed"] += 1
                hist.append({"status": "FAILED", "at": done_at.isoformat()})
        item.status_history = hist

    db.flush()
    return stats

