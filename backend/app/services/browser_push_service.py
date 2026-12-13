"""Browser Push Notification Service using Web Push / VAPID (pywebpush)."""

from dataclasses import dataclass
from datetime import datetime, timezone
from datetime import timedelta
import base64
import hashlib
import ipaddress
import json
import logging
import re
import socket
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

from pywebpush import WebPushException, webpush
import requests
from requests.adapters import HTTPAdapter
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.alerts import Alert
from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment
from app.models.notifications import BrowserPushSubscription, NotificationPreference
from app.models.telegram import NotificationDelivery
from app.notifications.transition import is_escalation_transition


logger = logging.getLogger(__name__)

PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "Informational": 5}
SEVERITY_RANK = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}
PRIORITY_TO_SEVERITY = {
    "P1": "CRITICAL",
    "P2": "HIGH",
    "P3": "MEDIUM",
    "P4": "LOW",
    "Informational": "LOW",
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_endpoint(endpoint: str) -> str:
    return hashlib.sha256(endpoint.strip().encode("utf-8")).hexdigest()


def mask_endpoint(endpoint: Optional[str]) -> str:
    raw = (endpoint or "").strip()
    if not raw:
        return "****"
    parsed = urlparse(raw)
    host = parsed.netloc or "push-endpoint"
    tail = raw[-8:] if len(raw) > 8 else raw
    return f"{parsed.scheme or 'https'}://{host}/...{tail}"


_ENDPOINT_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def sanitize_push_error(err: str, private_key: str = "") -> str:
    msg = str(err or "")
    if private_key and private_key.strip():
        msg = msg.replace(private_key.strip(), "[REDACTED]")
    msg = _ENDPOINT_URL_RE.sub(lambda m: mask_endpoint(m.group(0)), msg)
    return msg[:400]


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None and _is_forbidden_ip(mapped):
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _resolve_and_validate_host_ips(host: str, port: int, *, require_dns: bool = False) -> Tuple[bool, Optional[str], Optional[str]]:
    """Validate IP literal or resolved DNS records against all internal/loopback/IPv6 ranges."""
    clean_host = (host or "").strip("[]").lower()
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        if _is_forbidden_ip(ip_obj):
            return False, "Private, loopback, link-local, or internal IPv4/IPv6 addresses are not permitted.", None
        return True, None, str(ip_obj)
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
        resolved_ips: List[str] = []
        for _, _, _, _, sockaddr in infos:
            resolved_ip = ipaddress.ip_address(sockaddr[0])
            if _is_forbidden_ip(resolved_ip):
                return False, "Push endpoint resolves to a forbidden internal IPv4/IPv6 network address.", None
            resolved_ips.append(str(resolved_ip))
        if not resolved_ips and require_dns:
            return False, "Push endpoint hostname did not resolve to any address.", None
        return True, None, (resolved_ips[0] if resolved_ips else None)
    except socket.gaierror:
        if require_dns:
            return False, "Unable to resolve push endpoint hostname.", None
        return True, None, None


def validate_push_endpoint_url(endpoint: str, *, require_dns: bool = False) -> Tuple[bool, Optional[str]]:
    """Reject non-HTTPS, loopback/private/RFC1918/metadata/IPv6-internal IPs, and SSRF targets."""
    raw = (endpoint or "").strip()
    if len(raw) < 10 or len(raw) > 2000:
        return False, "Push subscription endpoint length is invalid."
    try:
        parsed = urlparse(raw)
    except Exception:
        return False, "Invalid push subscription endpoint URL."
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme != "https" or not host or parsed.username or parsed.password:
        return False, "Push subscription endpoint must be a valid HTTPS URL without credentials."
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal", ".localhost", ".arpa")):
        return False, "Internal or loopback hostnames are not permitted for push subscriptions."
    port = parsed.port or 443
    ok, err, _ = _resolve_and_validate_host_ips(host, port, require_dns=require_dns)
    return ok, err


class _PinnedHostHTTPAdapter(HTTPAdapter):
    """Pins TLS SNI & certificate hostname check to the original hostname when connecting by validated IP."""

    def __init__(self, orig_host: str, **kwargs: Any) -> None:
        self._orig_host = orig_host
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        kwargs["assert_hostname"] = self._orig_host
        kwargs["server_hostname"] = self._orig_host
        super().init_poolmanager(*args, **kwargs)


class _SafePushSession(requests.Session):
    """Requests session blocking HTTP redirects and DNS rebinding for Web Push delivery."""

    def resolve_redirects(self, resp: Any, req: Any, *args: Any, **kwargs: Any) -> Any:
        if resp is None or getattr(resp, "is_redirect", False) or getattr(resp, "status_code", None) in (301, 302, 303, 307, 308):
            raise ValueError("HTTP redirects are forbidden for Web Push delivery.")
        return iter(())

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        kwargs["allow_redirects"] = False
        parsed = urlparse(request.url or "")
        orig_host = (parsed.hostname or "").strip().lower()
        port = parsed.port or 443
        ok, err = validate_push_endpoint_url(request.url or "", require_dns=True)
        if not ok:
            raise ValueError(err or "Push subscription endpoint rejected by SSRF guard.")
        _, err_ip, pinned_ip = _resolve_and_validate_host_ips(orig_host, port, require_dns=True)
        if err_ip or not pinned_ip:
            raise ValueError(err_ip or "Unable to validate push endpoint IP.")

        # Pin TCP connection directly to validated IP while retaining original SNI/Host against DNS rebinding
        is_literal = False
        try:
            ipaddress.ip_address(orig_host.strip("[]"))
            is_literal = True
        except ValueError:
            pass

        if not is_literal:
            ip_netloc_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
            netloc = f"{ip_netloc_host}:{parsed.port}" if parsed.port else ip_netloc_host
            pinned_url = urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
            host_header = f"{orig_host}:{parsed.port}" if parsed.port else orig_host
            request.url = pinned_url
            request.headers["Host"] = host_header
            adapter = _PinnedHostHTTPAdapter(orig_host)
            self.mount(f"https://{ip_netloc_host}", adapter)

        resp = super().send(request, **kwargs)
        if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
            raise ValueError("HTTP redirects are forbidden for Web Push delivery.")
        return resp


def validate_vapid_public_key_format(raw_key: str) -> Tuple[bool, Optional[str], int]:
    """Verify URL-safe Base64 encoding and uncompressed 65-byte EC P-256 format."""
    cleaned = (raw_key or "").strip()
    if not cleaned:
        return False, "VAPID_PUBLIC_KEY is missing.", 0
    try:
        padded = cleaned + "=" * ((4 - (len(cleaned) % 4)) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return False, "VAPID_PUBLIC_KEY is not valid Base64URL.", 0
    if len(decoded) != 65 or decoded[0] != 0x04:
        return False, f"VAPID_PUBLIC_KEY decoded to {len(decoded)} bytes (expected 65-byte uncompressed P-256 key).", len(decoded)
    return True, None, len(decoded)


def map_push_delivery_stage(
    status: str,
    subscription_status: Optional[str] = None,
    displayed_confirmed: bool = False,
) -> str:
    """Map internal delivery/subscription state to explicit lifecycle stages without conflating HTTP acceptance with display."""
    if subscription_status == "EXPIRED":
        return "EXPIRED"
    if displayed_confirmed:
        return "DISPLAYED"
    up = (status or "").upper()
    if up == "ACCEPTED":
        return "SENT_TO_PUSH_SERVICE"
    if up in ("PENDING", "PROCESSING", "RETRY_PENDING"):
        return "QUEUED"
    return "FAILED"


def build_push_alert_payload(
    *,
    alert_uid: str,
    cve_id: str,
    package_name: str,
    severity: Optional[str],
    cvss_score: Optional[float],
    priority_level: str,
    match_classification: str = "POTENTIAL_MATCH",
    detected_at: Optional[datetime] = None,
    dashboard_url: str = "",
    cvss_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a concise Web Push JSON payload strictly from verified DB values."""
    sev = (severity or PRIORITY_TO_SEVERITY.get(priority_level, "HIGH")).upper()
    dt_str = (detected_at or utcnow()).strftime("%d-%b-%Y %H:%M UTC")
    if cvss_score is not None:
        cvss_display = f"{cvss_score:.1f} (v{cvss_version})" if cvss_version else f"{cvss_score:.1f}"
    else:
        cvss_display = "Not available"
    base = (dashboard_url or "").rstrip("/")
    rel_url = f"/?section=alerts&alert={alert_uid}"
    full_url = f"{base}{rel_url}" if base.startswith(("http://", "https://")) else rel_url
    return {
        "title": f"🚨 {sev} CVE Detected — {cve_id}",
        "body": f"Technology: {package_name} | CVSS: {cvss_display} | Classification: {match_classification}. Review the finding in TechStack CVE Watch.",
        "cve_id": cve_id,
        "severity": sev,
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "priority_level": priority_level,
        "match_classification": match_classification,
        "alert_uid": alert_uid,
        "detected_at": dt_str,
        "is_test": False,
        "url": rel_url,
        "dashboard_url": full_url,
        "tag": f"cvewatch-{alert_uid}",
    }


def build_push_test_payload(requested_by: str, test_ref: str) -> Dict[str, Any]:
    dt_str = utcnow().strftime("%d-%b-%Y %H:%M:%S UTC")
    return {
        "title": "🧪 TECHSTACK CVE WATCH — TEST NOTIFICATION",
        "body": (
            f"Notification Type: STATIC SIMULATION | Channel: Browser Push | "
            f"Test ID: {test_ref} | Generated: {dt_str} by {requested_by}. "
            "No actual vulnerability was detected."
        ),
        "alert_uid": test_ref,
        "severity": "TEST",
        "is_test": True,
        "url": "/?section=notifications",
        "tag": f"cvewatch-{test_ref}",
    }


@dataclass
class BrowserPushSendResult:
    success: bool
    delivery_status: str  # ACCEPTED, FAILED, RETRY_PENDING
    subscription_expired: bool = False
    error_message: Optional[str] = None
    attempts: int = 1
    retry_after_seconds: Optional[int] = None


class WebPushClient:
    """Official Web Push VAPID delivery wrapper powered by pywebpush."""

    def __init__(
        self,
        *,
        enabled: Optional[bool] = None,
        vapid_public_key: Optional[str] = None,
        vapid_private_key: Optional[str] = None,
        vapid_claims_subject: Optional[str] = None,
        max_retries: Optional[int] = None,
        sender_fn: Optional[Callable[..., Any]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        settings = get_settings()
        self.enabled = settings.BROWSER_PUSH_ENABLED if enabled is None else enabled
        self.vapid_public_key = (settings.VAPID_PUBLIC_KEY if vapid_public_key is None else vapid_public_key).strip()
        self.vapid_private_key = (settings.VAPID_PRIVATE_KEY if vapid_private_key is None else vapid_private_key).strip()
        self.vapid_claims_subject = (
            settings.VAPID_CLAIMS_SUBJECT if vapid_claims_subject is None else vapid_claims_subject
        ).strip()
        self.max_retries = max(1, settings.HTTP_MAX_RETRIES if max_retries is None else max_retries)
        self.sender_fn = sender_fn or webpush
        self.sleep_fn = sleep_fn or time.sleep

    def is_configured(self) -> Tuple[bool, Optional[str]]:
        if not self.enabled:
            return False, "Browser Push is disabled (BROWSER_PUSH_ENABLED=false)."
        if not self.vapid_public_key or not self.vapid_private_key:
            return False, "VAPID_PUBLIC_KEY or VAPID_PRIVATE_KEY is missing."
        if not self.vapid_claims_subject:
            return False, "VAPID_CLAIMS_SUBJECT is missing."
        return True, None

    def send_notification(self, subscription: BrowserPushSubscription, payload: Dict[str, Any]) -> BrowserPushSendResult:
        configured, err = self.is_configured()
        if not configured:
            return BrowserPushSendResult(
                success=False,
                delivery_status="FAILED",
                error_message=err,
                attempts=0,
            )

        ep_ok, ep_err = validate_push_endpoint_url(subscription.endpoint)
        if not ep_ok:
            return BrowserPushSendResult(
                success=False,
                delivery_status="FAILED",
                error_message=ep_err or "Push subscription endpoint rejected.",
                attempts=0,
            )

        subscription_info = {
            "endpoint": subscription.endpoint,
            "keys": {
                "p256dh": subscription.p256dh_key,
                "auth": subscription.auth_key,
            },
        }
        data_str = json.dumps(payload)
        last_err = "Unknown push error"

        for attempt in range(1, self.max_retries + 1):
            try:
                call_kwargs: Dict[str, Any] = {
                    "subscription_info": subscription_info,
                    "data": data_str,
                    "vapid_private_key": self.vapid_private_key,
                    "vapid_claims": {"sub": self.vapid_claims_subject},
                    "ttl": 3600,
                }
                if self.sender_fn is webpush:
                    call_kwargs["requests_session"] = _SafePushSession()
                self.sender_fn(**call_kwargs)
                return BrowserPushSendResult(
                    success=True,
                    delivery_status="ACCEPTED",
                    attempts=attempt,
                )
            except WebPushException as exc:
                status_code = getattr(getattr(exc, "response", None), "status_code", None)
                last_err = sanitize_push_error(f"WebPush HTTP {status_code or 'ERR'}: {exc}", self.vapid_private_key)
                if status_code in (404, 410):
                    return BrowserPushSendResult(
                        success=False,
                        delivery_status="FAILED",
                        subscription_expired=True,
                        error_message="Browser push subscription expired or unsubscribed (HTTP 404/410).",
                        attempts=attempt,
                    )
                if status_code in (400, 401, 403):
                    return BrowserPushSendResult(
                        success=False,
                        delivery_status="FAILED",
                        error_message=last_err,
                        attempts=attempt,
                    )
            except Exception as exc:
                last_err = sanitize_push_error(f"Browser push error: {exc}", self.vapid_private_key)

            if attempt < self.max_retries:
                self.sleep_fn(float(min(2 ** (attempt - 1), 8)))

        return BrowserPushSendResult(
            success=False,
            delivery_status="RETRY_PENDING",
            error_message=last_err,
            attempts=self.max_retries,
            retry_after_seconds=300,
        )


def dispatch_browser_push_for_alert(
    db: Session,
    *,
    alert: Alert,
    cve: Optional[CVE],
    tech: Optional[Technology],
    ra: Optional[RiskAssessment],
    outbox_event_id: Optional[int] = None,
    push_client: Optional[WebPushClient] = None,
    allow_severity: bool = True,
    is_manual_resend: bool = False,
) -> Dict[str, int]:
    """Send deduplicated Web Push alerts to all active eligible user subscriptions."""
    stats = {"push_sent": 0, "push_failed": 0, "push_retry_pending": 0, "push_expired": 0}
    if not allow_severity and not is_manual_resend:
        return stats

    client = push_client or WebPushClient()
    configured, _ = client.is_configured()
    if not configured:
        return stats

    subs = db.scalars(
        select(BrowserPushSubscription).where(
            BrowserPushSubscription.status == "ACTIVE",
            BrowserPushSubscription.is_active == True,  # noqa: E712
        )
    ).all()
    if not subs:
        return stats

    prefs_by_user = {
        p.user_id: p for p in db.scalars(select(NotificationPreference)).all()
    }
    sev_str = (
        (cve.severity if cve else None)
        or PRIORITY_TO_SEVERITY.get(ra.priority_level if ra else alert.priority_level, "HIGH")
    ).upper()
    sev_map_override = {"MODERATE": "MEDIUM", "NONE": "LOW", "INFO": "LOW"}
    sev_str = sev_map_override.get(sev_str, sev_str)
    sev_rank = SEVERITY_RANK.get(sev_str, 2)

    settings = get_settings()
    payload = build_push_alert_payload(
        alert_uid=alert.alert_uid,
        cve_id=alert.cve_id,
        package_name=tech.original_name if tech else alert.technology_name,
        severity=sev_str,
        cvss_score=cve.cvss_score if cve else (alert.summary_payload or {}).get("cvss_score"),
        priority_level=ra.priority_level if ra else alert.priority_level,
        match_classification=alert.match_classification,
        detected_at=alert.created_at,
        dashboard_url=settings.DASHBOARD_PUBLIC_URL,
        cvss_version=cve.cvss_version if cve else (alert.summary_payload or {}).get("cvss_version"),
    )
    rendered = f"{payload['title']}: {payload['body']}"

    is_escalation = is_escalation_transition(
        trigger_reason=alert.trigger_reason,
        payload_json=alert.summary_payload if isinstance(alert.summary_payload, dict) else None,
    )
    for sub in subs:
        if not is_manual_resend:
            pref = prefs_by_user.get(sub.user_id)
            if pref:
                if not pref.browser_push_enabled:
                    continue
                if sev_rank > SEVERITY_RANK.get(pref.min_severity.upper(), 2):
                    continue

        dedupe_key = None if is_manual_resend else f"push:{alert.id}:{sub.id}"
        if dedupe_key:
            existing = db.scalar(
                select(NotificationDelivery.id).where(NotificationDelivery.dedupe_key == dedupe_key)
            )
            if existing is not None:
                continue
            if not is_escalation and alert.cve_id:
                already_sent_cve = db.scalar(
                    select(NotificationDelivery.id).where(
                        NotificationDelivery.channel == "BROWSER_PUSH",
                        NotificationDelivery.push_subscription_id == sub.id,
                        NotificationDelivery.cve_id == alert.cve_id,
                        NotificationDelivery.is_test == False,  # noqa: E712
                        NotificationDelivery.status.in_(("ACCEPTED", "SENT", "DELIVERED", "READ")),
                    )
                    .limit(1)
                )
                if already_sent_cve is not None:
                    continue

        now = utcnow()
        delivery = NotificationDelivery(
            alert_id=alert.id,
            push_subscription_id=sub.id,
            outbox_event_id=outbox_event_id,
            channel="BROWSER_PUSH",
            is_test=False,
            dedupe_key=dedupe_key,
            cve_id=alert.cve_id,
            severity_label=f"{alert.priority_level} ({sev_str})",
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

        res = client.send_notification(sub, payload)
        done_at = utcnow()
        delivery.attempt_count = res.attempts
        delivery.status = res.delivery_status
        hist = list(delivery.status_history or [])
        hist.append({"status": res.delivery_status, "at": done_at.isoformat()})
        delivery.status_history = hist

        if res.success:
            delivery.sent_at = done_at
            delivery.error_message = None
            sub.last_success_at = done_at
            sub.last_error = None
            stats["push_sent"] += 1
        else:
            delivery.error_message = res.error_message
            sub.last_error = res.error_message
            if res.subscription_expired:
                sub.status = "EXPIRED"
                sub.is_active = False
                stats["push_expired"] += 1
            if res.delivery_status == "RETRY_PENDING":
                delivery.next_retry_at = done_at + timedelta(seconds=res.retry_after_seconds or 300)
                stats["push_retry_pending"] += 1
            else:
                stats["push_failed"] += 1
        db.flush()

    return stats


def retry_pending_push_deliveries(
    db: Session,
    client: Optional[WebPushClient] = None,
    *,
    force_all: bool = False,
    max_total_attempts: int = 5,
) -> Dict[str, int]:
    """Retry eligible RETRY_PENDING non-test Browser Push deliveries with bounded exponential backoff."""
    push_client = client or WebPushClient()
    stats = {"retried": 0, "accepted": 0, "failed": 0, "still_pending": 0, "expired": 0}
    configured, _ = push_client.is_configured()
    if not configured:
        return stats

    now = utcnow()
    deliveries = db.scalars(
        select(NotificationDelivery).where(
            NotificationDelivery.channel == "BROWSER_PUSH",
            NotificationDelivery.is_test == False,  # noqa: E712
            NotificationDelivery.status == "RETRY_PENDING",
        )
    ).all()
    if not deliveries:
        return stats

    sub_map = {
        s.id: s
        for s in db.scalars(
            select(BrowserPushSubscription).where(
                BrowserPushSubscription.status == "ACTIVE",
                BrowserPushSubscription.is_active == True,  # noqa: E712
            )
        ).all()
    }
    settings = get_settings()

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
        sub = sub_map.get(item.push_subscription_id) if item.push_subscription_id else None
        if not sub:
            item.status = "FAILED"
            item.next_retry_at = None
            item.error_message = "Push subscription is no longer active."
            stats["failed"] += 1
            continue

        alert = db.get(Alert, item.alert_id) if item.alert_id else None
        payload = (
            build_push_alert_payload(
                alert_uid=alert.alert_uid,
                cve_id=alert.cve_id,
                package_name=alert.technology_name,
                severity=None,
                cvss_score=(alert.summary_payload or {}).get("cvss_score"),
                priority_level=alert.priority_level,
                match_classification=alert.match_classification,
                detected_at=alert.created_at,
                dashboard_url=settings.DASHBOARD_PUBLIC_URL,
                cvss_version=(alert.summary_payload or {}).get("cvss_version"),
            )
            if alert
            else {
                "title": "TechStack CVE Watch Alert",
                "body": item.rendered_message[:200],
                "url": "/?section=alerts",
            }
        )

        stats["retried"] += 1
        res = push_client.send_notification(sub, payload)
        done_at = utcnow()
        item.attempt_count += res.attempts
        hist = list(item.status_history or [])
        if res.success:
            item.status = "ACCEPTED"
            item.error_message = None
            item.next_retry_at = None
            item.sent_at = done_at
            sub.last_success_at = done_at
            sub.last_error = None
            hist.append({"status": "ACCEPTED", "at": done_at.isoformat()})
            stats["accepted"] += 1
        else:
            item.error_message = res.error_message
            sub.last_error = res.error_message
            if res.subscription_expired:
                sub.status = "EXPIRED"
                sub.is_active = False
                item.status = "FAILED"
                item.next_retry_at = None
                hist.append({"status": "FAILED", "reason": "subscription_expired", "at": done_at.isoformat()})
                stats["expired"] += 1
                stats["failed"] += 1
            elif res.delivery_status == "RETRY_PENDING" and item.attempt_count < max_total_attempts:
                backoff_s = min(60 * (2 ** max(0, item.attempt_count - 1)), 3600)
                item.status = "RETRY_PENDING"
                item.next_retry_at = done_at + timedelta(seconds=backoff_s)
                hist.append({"status": "RETRY_PENDING", "at": done_at.isoformat()})
                stats["still_pending"] += 1
            else:
                item.status = "FAILED"
                item.next_retry_at = None
                hist.append({"status": "FAILED", "at": done_at.isoformat()})
                stats["failed"] += 1
        item.status_history = hist

    db.flush()
    return stats

