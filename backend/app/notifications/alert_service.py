"""Alert Generation, Fingerprinting, Deduplication, Escalation, and Retry Service."""

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.alerts import Alert, AlertDelivery, SecurityRecipient
from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.notifications.transition import (
    PRIORITY_RANK,
    AlertTransition,
    classify_alert_transition,
    is_escalation_transition,
)
from app.notifications.whatsapp import WhatsAppCloudClient, format_whatsapp_alert_message
from app.services.browser_push_service import WebPushClient
from app.services.realtime_notifications import (
    enqueue_alert_outbox_events,
    is_cve_eligible_for_live_notification,
    is_live_alert_delivery_allowed,
    process_pending_outbox_events,
    realtime_broker,
)
from app.services.telegram_service import TelegramBotClient


logger = logging.getLogger(__name__)


def compute_alert_fingerprint(
    cve_id: str,
    canonical_package: str,
    scope: str,
    match_classification: str,
    priority_level: str,
    is_kev: bool,
) -> str:
    raw = f"{cve_id}|{canonical_package.lower()}|{scope}|{match_classification}|{priority_level}|{int(is_kev)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _recommended_action(match_classification: str, is_kev: bool) -> str:
    if match_classification == "CONFIRMED_AFFECTED":
        if is_kev:
            return "URGENT: Apply vendor/distro security patch immediately and verify mitigation per CISA KEV."
        return "Schedule priority patching or apply vendor workaround and verify service restart."
    if match_classification == "POTENTIAL_MATCH":
        return "Verify exact installed package version and OS release on target hosts using read-only audit script."
    return "Review dependency relevance and monitor vendor advisory updates."


def process_alerts_and_notifications(
    db: Session,
    whatsapp_client: Optional[WhatsAppCloudClient] = None,
    telegram_client: Optional[TelegramBotClient] = None,
    push_client: Optional[WebPushClient] = None,
    async_outbox: bool = False,
) -> Dict[str, int]:
    """Generate idempotent alerts for actionable findings and enqueue/dispatch multi-channel notifications."""
    settings = get_settings()
    client = whatsapp_client or WhatsAppCloudClient()

    matches = db.scalars(
        select(TechnologyCVEMatch).where(
            TechnologyCVEMatch.match_classification.in_(("CONFIRMED_AFFECTED", "POTENTIAL_MATCH"))
        )
    ).all()
    cves = {c.id: c for c in db.scalars(select(CVE)).all()}
    techs = {t.id: t for t in db.scalars(select(Technology)).all()}
    risks = {r.match_id: r for r in db.scalars(select(RiskAssessment)).all()}
    existing_by_fp = {a.fingerprint: a for a in db.scalars(select(Alert)).all()}
    existing_by_match = {}
    for a in existing_by_fp.values():
        existing_by_match.setdefault(a.match_id, []).append(a)

    allow_live_whatsapp = not (async_outbox and whatsapp_client is None and not is_live_alert_delivery_allowed())
    recipients = (
        db.scalars(
            select(SecurityRecipient).where(SecurityRecipient.is_allowlisted == True)  # noqa: E712
        ).all()
        if allow_live_whatsapp
        else []
    )

    stats = {
        "alerts_created": 0,
        "alerts_deduped": 0,
        "notifications_sent": 0,
        "notifications_failed": 0,
        "outbox_events_created": 0,
        "telegram_sent": 0,
        "telegram_failed": 0,
        "telegram_retry_pending": 0,
        "push_sent": 0,
        "push_failed": 0,
        "push_retry_pending": 0,
        "push_expired": 0,
    }
    cooldown_sent_this_run = set()
    new_alert_bundles = []
    transition_by_alert_id: Dict[int, AlertTransition] = {}

    for m in matches:
        cve = cves.get(m.cve_pk)
        tech = techs.get(m.technology_id)
        ra = risks.get(m.id)
        if not cve or not tech or not ra:
            continue

        prior_alerts = existing_by_match.get(m.id, [])
        # Only generate brand-new alerts for P1, P2, or P3; allow P4/Informational only if de-escalating a prior alert
        if PRIORITY_RANK.get(ra.priority_level, 5) > 3 and not prior_alerts:
            continue

        fp = compute_alert_fingerprint(
            cve_id=cve.cve_id,
            canonical_package=tech.normalized_name,
            scope=tech.os_clue or "GLOBAL",
            match_classification=m.match_classification,
            priority_level=ra.priority_level,
            is_kev=cve.is_kev,
        )

        if fp in existing_by_fp:
            stats["alerts_deduped"] += 1
            existing_alert = existing_by_fp[fp]
            prev_payload = dict(existing_alert.summary_payload or {})
            prev_score = prev_payload.get("risk_score")
            if prev_score is not None and ra.risk_score is not None and abs(float(ra.risk_score) - float(prev_score)) >= 0.05:
                score_transition = classify_alert_transition(
                    has_prior_alert=True,
                    old_priority=existing_alert.priority_level,
                    new_priority=ra.priority_level,
                    old_match_classification=existing_alert.match_classification,
                    new_match_classification=m.match_classification,
                    old_is_kev=existing_alert.is_kev,
                    new_is_kev=cve.is_kev,
                    old_risk_score=float(prev_score),
                    new_risk_score=float(ra.risk_score),
                )
                prev_payload.update(
                    {
                        "cvss_score": cve.cvss_score,
                        "cvss_version": cve.cvss_version,
                        "cvss_details": cve.cvss_details_json or {},
                        "severity": cve.severity,
                        "epss_score": cve.epss_score,
                        "version_verification_status": m.version_verification_status,
                        "previous_risk_score": float(prev_score),
                        "risk_score": ra.risk_score,
                        "rationale": ra.rationale,
                        "last_score_transition_reason": score_transition.transition_reason,
                    }
                )
                existing_alert.summary_payload = prev_payload
                new_alert_bundles.append((existing_alert, cve, tech, ra))
                transition_by_alert_id[existing_alert.id] = score_transition
            continue

        # Determine explicit transition classification from prior alerts for this match_id
        def _alert_sort_key(a: Alert):
            dt = a.created_at
            if dt is None:
                dt = datetime.min.replace(tzinfo=timezone.utc)
            elif dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return (dt, a.id or 0)

        latest_prior = max(prior_alerts, key=_alert_sort_key) if prior_alerts else None
        prior_score = (latest_prior.summary_payload or {}).get("risk_score") if latest_prior else None
        transition = classify_alert_transition(
            has_prior_alert=latest_prior is not None,
            old_priority=latest_prior.priority_level if latest_prior else None,
            new_priority=ra.priority_level,
            old_match_classification=latest_prior.match_classification if latest_prior else None,
            new_match_classification=m.match_classification,
            old_is_kev=latest_prior.is_kev if latest_prior else None,
            new_is_kev=cve.is_kev,
            old_risk_score=float(prior_score) if prior_score is not None else None,
            new_risk_score=float(ra.risk_score) if ra.risk_score is not None else None,
        )
        trigger_reason = transition.trigger_reason

        alert_uid = f"ALT-{uuid.uuid4().hex[:10].upper()}"
        action_text = _recommended_action(m.match_classification, cve.is_kev)
        alert = Alert(
            alert_uid=alert_uid,
            fingerprint=fp,
            match_id=m.id,
            cve_id=cve.cve_id,
            technology_name=tech.original_name,
            priority_level=ra.priority_level,
            match_classification=m.match_classification,
            is_kev=cve.is_kev,
            status="OPEN",
            trigger_reason=trigger_reason,
            summary_payload={
                "cvss_score": cve.cvss_score,
                "cvss_version": cve.cvss_version,
                "cvss_details": cve.cvss_details_json or {},
                "severity": cve.severity,
                "epss_score": cve.epss_score,
                "version_verification_status": m.version_verification_status,
                "old_priority": transition.old_priority,
                "new_priority": transition.new_priority,
                "old_risk_score": transition.old_risk_score,
                "risk_score": ra.risk_score,
                "transition_direction": transition.transition_direction,
                "transition_reason": transition.transition_reason,
                "rationale": ra.rationale,
                "recommended_action": action_text,
            },
        )
        db.add(alert)
        db.flush()
        existing_by_fp[fp] = alert
        existing_by_match.setdefault(m.id, []).append(alert)
        new_alert_bundles.append((alert, cve, tech, ra))
        transition_by_alert_id[alert.id] = transition
        stats["alerts_created"] += 1

        is_escalation = transition.is_escalation
        wa_eligible, _wa_reason = is_cve_eligible_for_live_notification(cve)
        if recipients and (wa_eligible or is_escalation):
            msg_body = format_whatsapp_alert_message(
                alert_uid=alert_uid,
                cve_id=cve.cve_id,
                package_name=tech.original_name,
                severity=cve.severity,
                cvss_score=cve.cvss_score,
                is_kev=cve.is_kev,
                match_classification=m.match_classification,
                version_verification_status=m.version_verification_status,
                priority_level=ra.priority_level,
                short_explanation=cve.title or cve.description,
                recommended_action=action_text,
                dashboard_url=settings.DASHBOARD_PUBLIC_URL,
            )
            now_utc = datetime.now(timezone.utc)
            cooldown_cutoff = now_utc - timedelta(minutes=max(0, settings.WHATSAPP_COOLDOWN_MINUTES))
            family_key = tech.package_family if tech.package_family != "UNKNOWN" else tech.normalized_name

            for rec in recipients:
                if PRIORITY_RANK.get(ra.priority_level, 5) > PRIORITY_RANK.get(rec.min_priority, 2):
                    continue
                if ra.priority_level == "P1" or not rec.is_escalation_contact or trigger_reason in ("ESCALATED_TO_CONFIRMED", "NEW_KEV_STATUS"):
                    # Cooldown check for non-escalation repeats on the same CVE + package family + recipient
                    cd_mem_key = (rec.id, cve.cve_id, family_key)
                    if settings.WHATSAPP_COOLDOWN_MINUTES > 0 and trigger_reason not in ("ESCALATED_TO_CONFIRMED", "NEW_KEV_STATUS"):
                        if cd_mem_key in cooldown_sent_this_run:
                            continue
                        recent_same_cve = db.scalar(
                            select(AlertDelivery.id)
                            .join(Alert, AlertDelivery.alert_id == Alert.id)
                            .where(
                                AlertDelivery.recipient_id == rec.id,
                                Alert.cve_id == cve.cve_id,
                                AlertDelivery.status.in_(("ACCEPTED", "SENT", "DELIVERED", "READ", "MOCK / NOT SENT")),
                                AlertDelivery.created_at >= cooldown_cutoff,
                            )
                            .limit(1)
                        )
                        if recent_same_cve is not None:
                            continue
                        recent_same_family = db.scalar(
                            select(AlertDelivery.id)
                            .join(Alert, AlertDelivery.alert_id == Alert.id)
                            .where(
                                AlertDelivery.recipient_id == rec.id,
                                Alert.cve_id == cve.cve_id,
                                Alert.technology_name == tech.original_name,
                                AlertDelivery.status.in_(("ACCEPTED", "SENT", "DELIVERED", "READ", "MOCK / NOT SENT")),
                                AlertDelivery.created_at >= cooldown_cutoff,
                            )
                            .limit(1)
                        )
                        if recent_same_family is not None:
                            continue

                    res = client.send_text_alert(
                        rec.whatsapp_number_e164,
                        msg_body,
                        is_allowlisted=rec.is_allowlisted,
                        template_params=[
                            alert_uid,
                            ra.priority_level,
                            cve.cve_id,
                            tech.original_name,
                            "Confirmed" if m.match_classification == "CONFIRMED_AFFECTED" else "Potential",
                            action_text,
                        ],
                    )
                    final_st = res.delivery_status if res.success else res.delivery_status
                    delivery = AlertDelivery(
                        alert=alert,
                        recipient_id=rec.id,
                        channel="WHATSAPP",
                        delivery_mode=res.mode,
                        template_name=res.template_name,
                        severity_label=f"{ra.priority_level} ({cve.severity})",
                        status=final_st,
                        attempt_count=res.attempts,
                        provider_message_id=res.provider_message_id,
                        rendered_message=msg_body,
                        error_message=res.error_message,
                        status_history=[{"status": final_st, "at": now_utc.isoformat()}],
                    )
                    if res.success:
                        delivery.sent_at = now_utc
                        cooldown_sent_this_run.add(cd_mem_key)
                        stats["notifications_sent"] += 1
                    else:
                        stats["notifications_failed"] += 1
                    db.add(delivery)

    # Retry previously FAILED real alert deliveries (NEVER retry AMBIGUOUS_TIMEOUT or mock test runs)
    current_mode = (settings.WHATSAPP_MODE or "mock").lower()
    failed_deliveries = db.scalars(
        select(AlertDelivery).where(
            AlertDelivery.alert_id.is_not(None),
            AlertDelivery.delivery_mode == current_mode,
            AlertDelivery.status == "FAILED",
            AlertDelivery.attempt_count < 5,
        )
    ).all()
    rec_map = {r.id: r for r in recipients}
    for fd in failed_deliveries:
        rec = rec_map.get(fd.recipient_id)
        if not rec or not rec.is_allowlisted:
            continue
        fd_alert = db.get(Alert, fd.alert_id) if fd.alert_id else None
        fd_cve = db.scalar(select(CVE).where(CVE.cve_id == fd_alert.cve_id)) if fd_alert else None
        if fd_cve is not None:
            fd_eligible, _ = is_cve_eligible_for_live_notification(fd_cve)
            fd_escalated = bool(
                fd_alert
                and is_escalation_transition(
                    trigger_reason=fd_alert.trigger_reason,
                    payload_json=fd_alert.summary_payload if isinstance(fd_alert.summary_payload, dict) else None,
                )
            )
            if not fd_eligible and not fd_escalated:
                continue
        t_params = (
            [
                fd_alert.alert_uid,
                fd_alert.priority_level,
                fd_alert.cve_id,
                fd_alert.technology_name,
                "Confirmed" if fd_alert.match_classification == "CONFIRMED_AFFECTED" else "Potential",
                (fd_alert.summary_payload or {}).get("recommended_action") or "Review and patch.",
            ]
            if fd_alert
            else None
        )
        res = client.send_text_alert(rec.whatsapp_number_e164, fd.rendered_message, template_params=t_params)
        fd.attempt_count += res.attempts
        now_utc = datetime.now(timezone.utc)
        hist = list(fd.status_history or [])
        if res.success:
            fd.status = res.delivery_status
            fd.provider_message_id = res.provider_message_id
            fd.error_message = None
            fd.sent_at = now_utc
            hist.append({"status": res.delivery_status, "at": now_utc.isoformat()})
            fd.status_history = hist
            stats["notifications_sent"] += 1
        else:
            fd.status = res.delivery_status
            fd.error_message = res.error_message
            hist.append({"status": res.delivery_status, "at": now_utc.isoformat()})
            fd.status_history = hist
            stats["notifications_failed"] += 1

    created_events = enqueue_alert_outbox_events(
        db,
        new_alert_bundles,
        transitions_by_alert_id=transition_by_alert_id,
    )
    stats["outbox_events_created"] = len(created_events)

    for alert, cve, tech, ra in new_alert_bundles:
        tr = transition_by_alert_id.get(alert.id)
        if tr and tr.event_type == "RISK_SCORE_UPDATED":
            continue
        realtime_broker.publish(
            "alert.created",
            {
                "alert_uid": alert.alert_uid,
                "cve_id": cve.cve_id,
                "technology_name": tech.original_name,
                "priority_level": ra.priority_level,
                "severity": cve.severity,
                "is_kev": cve.is_kev,
            },
        )

    if not async_outbox:
        outbox_res = process_pending_outbox_events(
            db,
            telegram_client=telegram_client,
            push_client=push_client,
        )
        stats["telegram_sent"] = outbox_res["telegram_sent"]
        stats["telegram_failed"] = outbox_res["telegram_failed"]
        stats["telegram_retry_pending"] = outbox_res["telegram_retry_pending"]
        stats["push_sent"] = outbox_res["push_sent"]
        stats["push_failed"] = outbox_res["push_failed"]
        stats["push_retry_pending"] = outbox_res["push_retry_pending"]
        stats["push_expired"] = outbox_res["push_expired"]
        stats["notifications_sent"] += stats["telegram_sent"] + stats["push_sent"]
        stats["notifications_failed"] += stats["telegram_failed"] + stats["push_failed"]

    db.flush()
    return stats

