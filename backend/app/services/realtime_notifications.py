"""Event-Driven Transactional Outbox, Unified Policy, and Real-Time SSE Event Broker."""

import asyncio
from datetime import date, datetime, timedelta, timezone
import logging
import threading
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import session_scope
from app.models.alerts import Alert
from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.notifications import NotificationOutboxEvent, NotificationPreference
from app.models.system import ApplicationSetting
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.notifications.transition import (
    AlertTransition,
    is_escalation_transition,
    parse_priority_change_reason,
    priority_rank,
)
from app.services.browser_push_service import (
    PRIORITY_TO_SEVERITY,
    SEVERITY_RANK,
    WebPushClient,
    dispatch_browser_push_for_alert,
)
from app.services.telegram_service import (
    PRIORITY_RANK,
    TelegramBotClient,
    build_telegram_cve_alert_from_models,
    retry_pending_telegram_deliveries,
    sanitize_telegram_error,
)


logger = logging.getLogger(__name__)

DEFAULT_UNIFIED_POLICY: Dict[str, Any] = {
    "channels": {
        "CRITICAL": {"telegram": True, "browser_push": True},
        "HIGH": {"telegram": True, "browser_push": True},
        "MEDIUM": {"telegram": False, "browser_push": False},
        "LOW": {"telegram": False, "browser_push": False},
    },
    "notify_on_escalation": True,
    "notify_on_status_change": True,
    "notify_resolved": False,
    "quiet_hours_enabled": False,
    "quiet_hours_start": "22:00",
    "quiet_hours_end": "07:00",
    "max_retries": 3,
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def is_cve_eligible_for_live_notification(
    cve: Optional[CVE],
    *,
    now_utc: Optional[datetime] = None,
) -> Tuple[bool, str]:
    """Return (eligible, reason) so automated live alerts only fire for newly released CVEs."""
    settings = get_settings()
    if not getattr(settings, "NOTIFY_ONLY_NEWLY_RELEASED_CVES", True):
        return True, "RECENCY_GATE_DISABLED"
    if cve is None:
        return False, "MISSING_CVE_RECORD"

    now = now_utc or utcnow()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    max_age_hours = max(1, int(getattr(settings, "NEW_CVE_NOTIFICATION_MAX_AGE_HOURS", 48) or 48))
    max_age = timedelta(hours=max_age_hours)
    max_age_days = timedelta(days=max(1, (max_age_hours + 23) // 24))

    # CISA KEV addition within the recency window qualifies even when the underlying CVE is older
    if getattr(cve, "is_kev", False) and getattr(cve, "kev_date_added", None):
        try:
            kev_date = date.fromisoformat(str(cve.kev_date_added).strip()[:10])
            if now.date() - kev_date <= max_age_days:
                return True, "RECENT_CISA_KEV"
        except ValueError:
            pass

    pub = getattr(cve, "published_at", None)
    if pub is not None:
        if pub.tzinfo is None:
            pub = pub.replace(tzinfo=timezone.utc)
        if now - pub <= max_age:
            return True, "NEWLY_RELEASED_CVE"
        return False, f"PAST_CVE_PUBLISHED_{pub.date().isoformat()}"

    # Undated entries from Debian Tracker or prior CVE years must not trigger live notifications
    if (getattr(cve, "primary_source_name", None) or "").upper() == "DEBIAN_TRACKER":
        return False, "UNDATED_DEBIAN_TRACKER_CVE"

    if getattr(cve, "is_kev", False) and getattr(cve, "kev_date_added", None):
        try:
            kev_date = date.fromisoformat(str(cve.kev_date_added).strip()[:10])
            if now.date() - kev_date > max_age_days:
                return False, f"PAST_KEV_ADDED_{kev_date.isoformat()}"
        except ValueError:
            pass

    cve_id = (getattr(cve, "cve_id", None) or "").strip().upper()
    if cve_id.startswith("CVE-") and len(cve_id) >= 9:
        year_part = cve_id[4:8]
        if year_part.isdigit() and int(year_part) < now.year:
            return False, f"PAST_CVE_YEAR_{year_part}"

    lm = getattr(cve, "last_modified_at", None)
    if lm is not None:
        if lm.tzinfo is None:
            lm = lm.replace(tzinfo=timezone.utc)
        if now - lm > max_age:
            return False, f"PAST_CVE_MODIFIED_{lm.date().isoformat()}"

    return True, "ELIGIBLE_NO_PUBLISH_DATE"


class RealtimeEventBroker:
    """Thread-safe Server-Sent Events (SSE) pub/sub broker for real-time dashboard updates."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._subscribers: Set[asyncio.Queue] = set()

    def set_event_loop(self, loop: Optional[asyncio.AbstractEventLoop]) -> None:
        with self._lock:
            self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, event_type: str, data: Dict[str, Any]) -> None:
        payload = {
            "type": event_type,
            "timestamp": utcnow().isoformat(),
            "data": data,
        }
        with self._lock:
            loop = self._loop
            subs = list(self._subscribers)

        for q in subs:
            try:
                if loop is not None and loop.is_running():
                    def _put(queue_ref=q, item=payload):
                        if queue_ref.full():
                            try:
                                queue_ref.get_nowait()
                            except asyncio.QueueEmpty:
                                pass
                        queue_ref.put_nowait(item)

                    loop.call_soon_threadsafe(_put)
                else:
                    if q.full():
                        q.get_nowait()
                    q.put_nowait(payload)
            except Exception as exc:
                logger.debug("Realtime SSE broker publish skipped: %s", exc)


realtime_broker = RealtimeEventBroker()

_app_live_lock = threading.Lock()
_app_is_live: bool = False


def set_application_live(is_live: bool) -> None:
    """Track whether the FastAPI runtime is actively running live monitoring."""
    global _app_is_live
    with _app_live_lock:
        _app_is_live = bool(is_live)


def is_application_live() -> bool:
    with _app_live_lock:
        return _app_is_live


def is_live_alert_delivery_allowed() -> bool:
    """Return True only when the live server runtime, scheduler, and live-delivery gate are active."""
    settings = get_settings()
    return (
        is_application_live()
        and bool(settings.SCHEDULER_ENABLED)
        and bool(settings.LIVE_ALERT_DELIVERY_ENABLED)
    )


def get_unified_notification_policy(db: Session) -> Dict[str, Any]:
    """Load unified org notification policy merged with telegram_policy for compatibility."""
    setting = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "notification_policy"))
    tg_setting = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_policy"))

    policy = {
        "channels": {k: dict(v) for k, v in DEFAULT_UNIFIED_POLICY["channels"].items()},
        "notify_on_escalation": DEFAULT_UNIFIED_POLICY["notify_on_escalation"],
        "notify_on_status_change": DEFAULT_UNIFIED_POLICY["notify_on_status_change"],
        "notify_resolved": DEFAULT_UNIFIED_POLICY["notify_resolved"],
        "quiet_hours_enabled": DEFAULT_UNIFIED_POLICY["quiet_hours_enabled"],
        "quiet_hours_start": DEFAULT_UNIFIED_POLICY["quiet_hours_start"],
        "quiet_hours_end": DEFAULT_UNIFIED_POLICY["quiet_hours_end"],
        "max_retries": DEFAULT_UNIFIED_POLICY["max_retries"],
    }

    if tg_setting and isinstance(tg_setting.value_json, dict):
        tg_raw = tg_setting.value_json
        sevs = tg_raw.get("severities")
        if isinstance(sevs, dict):
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                if sev in sevs:
                    policy["channels"][sev]["telegram"] = bool(sevs[sev])
        for k in ("notify_on_escalation", "notify_on_status_change", "notify_resolved"):
            if k in tg_raw:
                policy[k] = bool(tg_raw[k])

    if setting and isinstance(setting.value_json, dict):
        raw = setting.value_json
        ch_raw = raw.get("channels")
        if isinstance(ch_raw, dict):
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                if isinstance(ch_raw.get(sev), dict):
                    if "telegram" in ch_raw[sev]:
                        policy["channels"][sev]["telegram"] = bool(ch_raw[sev]["telegram"])
                    if "browser_push" in ch_raw[sev]:
                        policy["channels"][sev]["browser_push"] = bool(ch_raw[sev]["browser_push"])
        for k in ("notify_on_escalation", "notify_on_status_change", "notify_resolved", "quiet_hours_enabled"):
            if k in raw:
                policy[k] = bool(raw[k])
        for k in ("quiet_hours_start", "quiet_hours_end"):
            if isinstance(raw.get(k), str) and raw[k].strip():
                policy[k] = raw[k].strip()
        if "max_retries" in raw:
            try:
                policy["max_retries"] = max(1, min(10, int(raw["max_retries"])))
            except (TypeError, ValueError):
                pass

    return policy


def save_unified_notification_policy(db: Session, policy_data: Dict[str, Any], updated_by: str) -> Dict[str, Any]:
    """Persist unified policy and mirror Telegram severity flags to telegram_policy."""
    row = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "notification_policy"))
    if row:
        row.value_json = policy_data
        row.updated_by = updated_by
    else:
        db.add(ApplicationSetting(key="notification_policy", value_json=policy_data, updated_by=updated_by))

    tg_payload = {
        "severities": {
            sev: bool(policy_data["channels"][sev]["telegram"])
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
        "notify_on_escalation": bool(policy_data.get("notify_on_escalation", True)),
        "notify_on_status_change": bool(policy_data.get("notify_on_status_change", True)),
        "notify_resolved": bool(policy_data.get("notify_resolved", False)),
    }
    tg_row = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_policy"))
    if tg_row:
        tg_row.value_json = tg_payload
        tg_row.updated_by = updated_by
    else:
        db.add(ApplicationSetting(key="telegram_policy", value_json=tg_payload, updated_by=updated_by))

    db.flush()
    return policy_data


def _in_quiet_hours(now_utc: datetime, policy: Dict[str, Any], user_pref: Optional[NotificationPreference] = None) -> bool:
    enabled = user_pref.quiet_hours_enabled if user_pref is not None else policy.get("quiet_hours_enabled", False)
    if not enabled:
        return False
    start_s = (user_pref.quiet_hours_start if user_pref and user_pref.quiet_hours_start else policy.get("quiet_hours_start")) or "22:00"
    end_s = (user_pref.quiet_hours_end if user_pref and user_pref.quiet_hours_end else policy.get("quiet_hours_end")) or "07:00"
    try:
        sh, sm = [int(x) for x in start_s.split(":", 1)]
        eh, em = [int(x) for x in end_s.split(":", 1)]
    except Exception:
        return False
    cur_m = now_utc.hour * 60 + now_utc.minute
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    if start_m <= end_m:
        return start_m <= cur_m < end_m
    return cur_m >= start_m or cur_m < end_m


def _resolve_bundle_transition(
    alert: Alert,
    ra: Optional[RiskAssessment],
    transitions_by_alert_id: Optional[Dict[int, AlertTransition]],
) -> Dict[str, Any]:
    """Extract normalized transition metadata for an alert bundle."""
    tr = transitions_by_alert_id.get(alert.id) if transitions_by_alert_id and alert.id else None
    if tr is not None:
        return {
            "event_type": tr.event_type,
            "trigger_reason": tr.trigger_reason,
            "old_priority": tr.old_priority,
            "new_priority": tr.new_priority,
            "old_risk_score": tr.old_risk_score,
            "new_risk_score": tr.new_risk_score,
            "transition_direction": tr.transition_direction,
            "transition_reason": tr.transition_reason,
            "is_escalation": tr.is_escalation,
        }

    trig = alert.trigger_reason or "NEW_MATCH"
    summary = alert.summary_payload if isinstance(alert.summary_payload, dict) else {}
    old_prio = summary.get("old_priority")
    new_prio = summary.get("new_priority") or (ra.priority_level if ra else alert.priority_level)
    if not old_prio:
        parsed = parse_priority_change_reason(trig)
        if parsed:
            old_prio, new_prio = parsed

    if trig in ("ESCALATED_TO_CONFIRMED", "NEW_KEV_STATUS") or trig.startswith("PRIORITY_ESCALATED_"):
        ev_type = "ALERT_ESCALATED"
        direction = "ESCALATED"
        is_esc = True
    elif trig.startswith("PRIORITY_DEESCALATED_") or trig == "CLASSIFICATION_DEESCALATED":
        ev_type = "ALERT_DEESCALATED"
        direction = "DEESCALATED"
        is_esc = False
    elif trig.startswith("PRIORITY_CHANGED_") and old_prio and new_prio:
        if priority_rank(new_prio) < priority_rank(old_prio):
            ev_type = "ALERT_ESCALATED"
            direction = "ESCALATED"
            is_esc = True
        elif priority_rank(new_prio) > priority_rank(old_prio):
            ev_type = "ALERT_DEESCALATED"
            direction = "DEESCALATED"
            is_esc = False
        else:
            ev_type = "RISK_SCORE_UPDATED"
            direction = "SCORE_UPDATED"
            is_esc = False
    elif trig.startswith("RISK_SCORE_UPDATED") or trig == "STATE_UPDATED":
        ev_type = "RISK_SCORE_UPDATED"
        direction = "SCORE_UPDATED"
        is_esc = False
    else:
        ev_type = "ALERT_CREATED"
        direction = "CREATED"
        is_esc = False

    return {
        "event_type": ev_type,
        "trigger_reason": trig,
        "old_priority": old_prio,
        "new_priority": new_prio,
        "old_risk_score": summary.get("old_risk_score"),
        "new_risk_score": ra.risk_score if ra else summary.get("risk_score"),
        "transition_direction": summary.get("transition_direction") or direction,
        "transition_reason": summary.get("transition_reason") or f"Transition classified via {trig}",
        "is_escalation": is_esc,
    }


def enqueue_alert_outbox_events(
    db: Session,
    alert_bundles: Sequence[Tuple[Alert, CVE, Technology, RiskAssessment]],
    *,
    transitions_by_alert_id: Optional[Dict[int, AlertTransition]] = None,
) -> List[NotificationOutboxEvent]:
    """Create deduplicated transactional outbox events inside the same DB transaction as finding/alert creation."""
    created: List[NotificationOutboxEvent] = []
    # Deduplicate same-CVE alerts within a single scan batch (e.g., 8 Linux kernel metapackages -> 1 CVE alert),
    # prioritizing CONFIRMED_AFFECTED over POTENTIAL_MATCH.
    sorted_bundles = sorted(
        alert_bundles,
        key=lambda item: (
            0 if item[0].match_classification == "CONFIRMED_AFFECTED" else 1,
            item[0].id or 0,
        ),
    )
    seen_batch_keys: Set[Tuple[str, str]] = set()
    packages_by_key: Dict[Tuple[str, str], List[str]] = {}
    resolved_meta: List[Tuple[Alert, CVE, Technology, RiskAssessment, Dict[str, Any]]] = []
    for alert, cve, tech, ra in sorted_bundles:
        tmeta = _resolve_bundle_transition(alert, ra, transitions_by_alert_id)
        bkey = (cve.cve_id, tmeta["event_type"])
        packages_by_key.setdefault(bkey, []).append(tech.original_name)
        resolved_meta.append((alert, cve, tech, ra, tmeta))

    for alert, cve, tech, ra, tmeta in resolved_meta:
        sev = (cve.severity or PRIORITY_TO_SEVERITY.get(ra.priority_level, "HIGH")).upper()
        ev_type = tmeta["event_type"]
        batch_key = (cve.cve_id, ev_type)
        if batch_key in seen_batch_keys:
            continue
        seen_batch_keys.add(batch_key)

        is_escalation = bool(tmeta["is_escalation"])
        if not is_escalation and ev_type != "RISK_SCORE_UPDATED":
            eligible, reason = is_cve_eligible_for_live_notification(cve)
            if not eligible:
                logger.info(
                    "Skipping live outbox notification for past/undated CVE %s (%s; %s); alert %s kept in dashboard.",
                    cve.cve_id,
                    ev_type,
                    reason,
                    alert.alert_uid,
                )
                continue

        if ev_type == "ALERT_CREATED":
            existing_open = db.scalar(
                select(NotificationOutboxEvent.id).where(
                    NotificationOutboxEvent.cve_id == cve.cve_id,
                    NotificationOutboxEvent.event_type == "ALERT_CREATED",
                    NotificationOutboxEvent.status.in_(("PENDING", "PROCESSING")),
                )
            )
        else:
            existing_open = db.scalar(
                select(NotificationOutboxEvent.id).where(
                    NotificationOutboxEvent.cve_id == cve.cve_id,
                    NotificationOutboxEvent.event_type == ev_type,
                    NotificationOutboxEvent.priority_level == ra.priority_level,
                    NotificationOutboxEvent.status.in_(("PENDING", "PROCESSING")),
                )
            )
        if existing_open is not None:
            continue

        matched_pkgs = packages_by_key.get(batch_key, [tech.original_name])
        ev = NotificationOutboxEvent(
            event_uid=f"EVT-{uuid.uuid4().hex[:10].upper()}",
            event_type=ev_type,
            alert_id=alert.id,
            cve_id=cve.cve_id,
            severity=sev,
            priority_level=ra.priority_level,
            payload_json={
                "alert_uid": alert.alert_uid,
                "technology_name": tech.original_name,
                "matched_packages_count": len(matched_pkgs),
                "cvss_score": cve.cvss_score,
                "is_kev": cve.is_kev,
                "match_classification": alert.match_classification,
                "trigger_reason": tmeta["trigger_reason"],
                "old_priority": tmeta["old_priority"],
                "new_priority": tmeta["new_priority"],
                "old_risk_score": tmeta["old_risk_score"],
                "new_risk_score": tmeta["new_risk_score"],
                "transition_direction": tmeta["transition_direction"],
                "transition_reason": tmeta["transition_reason"],
                "is_escalation": is_escalation,
            },
            status="PENDING",
            attempt_count=0,
        )
        db.add(ev)
        created.append(ev)
    if created:
        db.flush()
    return created


def process_outbox_event(
    db: Session,
    event: NotificationOutboxEvent,
    *,
    telegram_client: Optional[TelegramBotClient] = None,
    push_client: Optional[WebPushClient] = None,
) -> Dict[str, int]:
    """Execute Telegram and Browser Push dispatch independently for a single outbox event."""
    stats = {
        "telegram_sent": 0,
        "telegram_failed": 0,
        "telegram_retry_pending": 0,
        "push_sent": 0,
        "push_failed": 0,
        "push_retry_pending": 0,
        "push_expired": 0,
    }
    alert = db.get(Alert, event.alert_id) if event.alert_id else None
    if not alert:
        event.status = "FAILED"
        event.last_error = "Associated alert no longer exists."
        event.processed_at = utcnow()
        db.flush()
        return stats

    policy = get_unified_notification_policy(db)
    if alert.status == "RESOLVED" and not policy.get("notify_resolved", False):
        event.status = "COMPLETED"
        event.processed_at = utcnow()
        db.flush()
        return stats

    if alert.match_classification not in ("CONFIRMED_AFFECTED", "POTENTIAL_MATCH"):
        event.status = "COMPLETED"
        event.processed_at = utcnow()
        db.flush()
        return stats

    event.status = "PROCESSING"
    event.attempt_count += 1
    db.flush()

    match = db.get(TechnologyCVEMatch, alert.match_id)
    cve = db.get(CVE, match.cve_pk) if match else db.scalar(select(CVE).where(CVE.cve_id == alert.cve_id))
    tech = db.get(Technology, match.technology_id) if match else None
    ra = db.scalar(select(RiskAssessment).where(RiskAssessment.match_id == alert.match_id)) if match else None

    is_escalation_event = is_escalation_transition(
        event_type=event.event_type,
        trigger_reason=alert.trigger_reason,
        payload_json=event.payload_json if isinstance(event.payload_json, dict) else None,
    )
    if event.event_type == "RISK_SCORE_UPDATED":
        event.status = "COMPLETED"
        event.last_error = "Score-only update recorded; external notification suppressed."
        event.processed_at = utcnow()
        db.flush()
        return stats
    if not is_escalation_event:
        eligible, reason = is_cve_eligible_for_live_notification(cve)
        if not eligible:
            event.status = "COMPLETED"
            event.last_error = f"Skipped live alert ({reason}); finding preserved in dashboard."
            event.processed_at = utcnow()
            db.flush()
            return stats

    sev_key = ((cve.severity if cve else event.severity) or PRIORITY_TO_SEVERITY.get(alert.priority_level, "HIGH")).upper()
    if sev_key not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        sev_key = PRIORITY_TO_SEVERITY.get(alert.priority_level, "HIGH")

    channel_rules = policy["channels"].get(sev_key, {"telegram": False, "browser_push": False})
    allow_tg = bool(channel_rules.get("telegram", False))
    allow_push = bool(channel_rules.get("browser_push", False))

    now_utc = utcnow()
    # Critical alerts bypass quiet hours so urgent exploits are never suppressed.
    if sev_key != "CRITICAL" and _in_quiet_hours(now_utc, policy):
        allow_tg = False
        allow_push = False

    settings = get_settings()
    tg_client = telegram_client or TelegramBotClient(max_retries=policy.get("max_retries", settings.TELEGRAM_MAX_RETRIES))
    wp_client = push_client or WebPushClient(max_retries=policy.get("max_retries", settings.HTTP_MAX_RETRIES))

    # 1. Dispatch Telegram independently
    if allow_tg and tg_client.enabled:
        recipients = db.scalars(
            select(TelegramRecipient).where(
                TelegramRecipient.status == "APPROVED",
                TelegramRecipient.is_active == True,  # noqa: E712
            )
        ).all()
        prefs_by_user = {p.user_id: p for p in db.scalars(select(NotificationPreference)).all()}
        rendered = build_telegram_cve_alert_from_models(
            db,
            alert=alert,
            cve=cve,
            tech=tech,
            ra=ra,
            match=match,
            trigger_reason=alert.trigger_reason,
            parse_mode=tg_client.parse_mode,
        )

        is_escalation = is_escalation_event
        for rec in recipients:
            if PRIORITY_RANK.get(alert.priority_level, 5) > PRIORITY_RANK.get(rec.min_priority, 2):
                continue
            if rec.user_id and rec.user_id in prefs_by_user:
                pref = prefs_by_user[rec.user_id]
                if not pref.telegram_enabled:
                    continue
                if SEVERITY_RANK.get(sev_key, 2) > SEVERITY_RANK.get(pref.min_severity.upper(), 2):
                    continue
                if sev_key != "CRITICAL" and _in_quiet_hours(now_utc, policy, pref):
                    continue

            dedupe_key = f"telegram:{alert.id}:{rec.id}"
            if db.scalar(select(NotificationDelivery.id).where(NotificationDelivery.dedupe_key == dedupe_key)) is not None:
                continue
            if not is_escalation and alert.cve_id:
                already_sent_cve = db.scalar(
                    select(NotificationDelivery.id)
                    .where(
                        NotificationDelivery.channel == "TELEGRAM",
                        NotificationDelivery.recipient_id == rec.id,
                        NotificationDelivery.cve_id == alert.cve_id,
                        NotificationDelivery.is_test == False,  # noqa: E712
                        NotificationDelivery.status.in_(("ACCEPTED", "SENT", "DELIVERED", "READ")),
                    )
                    .limit(1)
                )
                if already_sent_cve is not None:
                    continue

            d_now = utcnow()
            delivery = NotificationDelivery(
                alert_id=alert.id,
                recipient_id=rec.id,
                outbox_event_id=event.id,
                channel="TELEGRAM",
                is_test=False,
                dedupe_key=dedupe_key,
                cve_id=alert.cve_id,
                severity_label=f"{alert.priority_level} ({sev_key})",
                status="PROCESSING",
                attempt_count=0,
                rendered_message=rendered,
                status_history=[{"status": "PENDING", "at": d_now.isoformat()}, {"status": "PROCESSING", "at": d_now.isoformat()}],
            )
            db.add(delivery)
            db.flush()
            try:
                res = tg_client.send_message(rec.telegram_chat_id, rendered)
                done_at = utcnow()
                delivery.attempt_count = res.attempts
                delivery.status = res.delivery_status
                hist = list(delivery.status_history or [])
                if res.success:
                    delivery.provider_message_id = res.provider_message_id
                    delivery.error_message = None
                    delivery.sent_at = done_at
                    stats["telegram_sent"] += 1
                else:
                    delivery.error_message = res.error_message
                    if res.delivery_status == "RETRY_PENDING":
                        delivery.next_retry_at = done_at + timedelta(seconds=res.retry_after_seconds or 300)
                        stats["telegram_retry_pending"] += 1
                    else:
                        stats["telegram_failed"] += 1
                hist.append({"status": res.delivery_status, "at": done_at.isoformat()})
                delivery.status_history = hist
                db.flush()
            except Exception as exc:
                err_at = utcnow()
                delivery.status = "FAILED"
                delivery.attempt_count = max(1, delivery.attempt_count)
                delivery.error_message = sanitize_telegram_error(str(exc), tg_client.bot_token)
                hist = list(delivery.status_history or [])
                hist.append({"status": "FAILED", "at": err_at.isoformat()})
                delivery.status_history = hist
                stats["telegram_failed"] += 1
                db.flush()

    # 2. Dispatch Browser Push independently
    push_stats = dispatch_browser_push_for_alert(
        db,
        alert=alert,
        cve=cve,
        tech=tech,
        ra=ra,
        outbox_event_id=event.id,
        push_client=wp_client,
        allow_severity=allow_push,
    )
    for k, v in push_stats.items():
        stats[k] += v

    total_fail = stats["telegram_failed"] + stats["telegram_retry_pending"] + stats["push_failed"] + stats["push_retry_pending"]
    total_ok = stats["telegram_sent"] + stats["push_sent"]
    if total_fail > 0 and total_ok > 0:
        event.status = "PARTIAL"
    elif total_fail > 0 and total_ok == 0:
        event.status = "FAILED"
    else:
        event.status = "COMPLETED"
    event.processed_at = utcnow()
    db.flush()

    realtime_broker.publish(
        "notification.updated",
        {
            "alert_uid": alert.alert_uid,
            "cve_id": alert.cve_id,
            "severity": sev_key,
            "event_uid": event.event_uid,
            "status": event.status,
            **stats,
        },
    )
    return stats


def process_pending_outbox_events(
    db: Session,
    *,
    telegram_client: Optional[TelegramBotClient] = None,
    push_client: Optional[WebPushClient] = None,
    limit: int = 100,
    include_retries: bool = True,
) -> Dict[str, int]:
    """Drain PENDING outbox events and optionally retry eligible RETRY_PENDING deliveries."""
    summary = {
        "events_processed": 0,
        "telegram_sent": 0,
        "telegram_failed": 0,
        "telegram_retry_pending": 0,
        "push_sent": 0,
        "push_failed": 0,
        "push_retry_pending": 0,
        "push_expired": 0,
    }
    pending_events = db.scalars(
        select(NotificationOutboxEvent)
        .where(NotificationOutboxEvent.status == "PENDING")
        .order_by(NotificationOutboxEvent.created_at.asc())
        .limit(max(1, limit))
    ).all()
    for ev in pending_events:
        summary["events_processed"] += 1
        res = process_outbox_event(db, ev, telegram_client=telegram_client, push_client=push_client)
        for k in ("telegram_sent", "telegram_failed", "telegram_retry_pending", "push_sent", "push_failed", "push_retry_pending", "push_expired"):
            summary[k] += res[k]

    if include_retries:
        tg_retry = retry_pending_telegram_deliveries(db, client=telegram_client)
        summary["telegram_sent"] += tg_retry["accepted"]
        summary["telegram_failed"] += tg_retry["failed"]
        summary["telegram_retry_pending"] += tg_retry["still_pending"]

        from app.services.browser_push_service import retry_pending_push_deliveries

        push_retry = retry_pending_push_deliveries(db, client=push_client)
        summary["push_sent"] += push_retry["accepted"]
        summary["push_failed"] += push_retry["failed"]
        summary["push_retry_pending"] += push_retry["still_pending"]
        summary["push_expired"] += push_retry["expired"]
    db.flush()
    return summary


def recover_stale_outbox_events(db: Session) -> int:
    """Reset interrupted PROCESSING outbox events and deliveries back for safe recovery on startup."""
    stale = db.scalars(
        select(NotificationOutboxEvent).where(NotificationOutboxEvent.status == "PROCESSING")
    ).all()
    for ev in stale:
        ev.status = "PENDING"
    stale_deliveries = db.scalars(
        select(NotificationDelivery).where(
            NotificationDelivery.status == "PROCESSING",
            NotificationDelivery.is_test == False,  # noqa: E712
        )
    ).all()
    now = utcnow()
    for d in stale_deliveries:
        d.status = "RETRY_PENDING"
        d.next_retry_at = now
        hist = list(d.status_history or [])
        hist.append({"status": "RETRY_PENDING", "reason": "recovered_after_restart", "at": now.isoformat()})
        d.status_history = hist
    if stale or stale_deliveries:
        db.flush()
    return len(stale)


_outbox_worker_lock = threading.Lock()
_outbox_worker_thread: Optional[threading.Thread] = None


def trigger_async_outbox_worker() -> None:
    """Spawn a background worker thread strictly when the app is live and automated alerts are allowed."""
    global _outbox_worker_thread
    if ":memory:" in (get_settings().DATABASE_URL or ""):
        return
    if not is_live_alert_delivery_allowed():
        logger.info("Automated outbox worker skipped because live alert delivery is inactive.")
        return

    def _run():
        if not _outbox_worker_lock.acquire(blocking=False):
            return
        try:
            # Commit each outbox event individually so concurrent HTTP requests never hit SQLite lock starvation
            while True:
                if not is_live_alert_delivery_allowed():
                    logger.info("Stopping background notification outbox worker: application is no longer live.")
                    break
                with session_scope() as db:
                    res = process_pending_outbox_events(db, limit=1, include_retries=False)
                    if res["events_processed"] == 0:
                        break
                import time
                time.sleep(0.02)
            if is_live_alert_delivery_allowed():
                with session_scope() as db:
                    retry_pending_telegram_deliveries(db)
                    from app.services.browser_push_service import retry_pending_push_deliveries
                    retry_pending_push_deliveries(db)
        except Exception:
            logger.exception("Background notification outbox worker failed")
        finally:
            _outbox_worker_lock.release()

    t = threading.Thread(target=_run, name="cvewatch-outbox-worker", daemon=True)
    _outbox_worker_thread = t
    t.start()


def wait_for_outbox_worker(timeout: float = 3.0) -> None:
    """Wait briefly for an active background outbox worker before shutdown/engine disposal."""
    t = _outbox_worker_thread
    if t is not None and t.is_alive():
        t.join(timeout=timeout)

