"""Explicit Priority Transition Classification and Escalation Gating Helpers."""

from dataclasses import dataclass
import re
from typing import Any, Dict, Optional, Tuple


PRIORITY_RANK: Dict[str, int] = {
    "P1": 1,
    "P2": 2,
    "P3": 3,
    "P4": 4,
    "Informational": 5,
}

_LEGACY_PRIO_RE = re.compile(
    r"^PRIORITY_(?:CHANGED|ESCALATED|DEESCALATED)_(P[1-4]|Informational)_TO_(P[1-4]|Informational)$"
)


@dataclass(frozen=True)
class AlertTransition:
    """Normalized classification of a finding/alert state transition."""

    event_type: str  # ALERT_CREATED | ALERT_ESCALATED | ALERT_DEESCALATED | RISK_SCORE_UPDATED
    trigger_reason: str
    transition_direction: str  # CREATED | ESCALATED | DEESCALATED | SCORE_UPDATED | UNCHANGED
    transition_reason: str
    old_priority: Optional[str]
    new_priority: str
    old_risk_score: Optional[float]
    new_risk_score: Optional[float]
    is_escalation: bool


def priority_rank(priority: Optional[str]) -> int:
    """Return numeric urgency rank (lower is higher severity: P1=1 .. Informational=5)."""
    if not priority:
        return 5
    return PRIORITY_RANK.get(str(priority).strip(), 5)


def parse_priority_change_reason(reason: Optional[str]) -> Optional[Tuple[str, str]]:
    """Extract (old_priority, new_priority) from PRIORITY_*_TO_* trigger reason strings."""
    if not reason:
        return None
    m = _LEGACY_PRIO_RE.match(reason.strip())
    if not m:
        return None
    return m.group(1), m.group(2)


def classify_alert_transition(
    *,
    has_prior_alert: bool,
    old_priority: Optional[str],
    new_priority: str,
    old_match_classification: Optional[str] = None,
    new_match_classification: str = "POTENTIAL_MATCH",
    old_is_kev: Optional[bool] = None,
    new_is_kev: bool = False,
    old_risk_score: Optional[float] = None,
    new_risk_score: Optional[float] = None,
    score_epsilon: float = 0.05,
) -> AlertTransition:
    """Classify an alert/risk change strictly by rank comparison, KEV/confirmation state, and score delta."""
    if not has_prior_alert or not old_priority:
        return AlertTransition(
            event_type="ALERT_CREATED",
            trigger_reason="NEW_MATCH",
            transition_direction="CREATED",
            transition_reason="New qualifying finding alert created",
            old_priority=None,
            new_priority=new_priority,
            old_risk_score=None,
            new_risk_score=new_risk_score,
            is_escalation=False,
        )

    if old_match_classification != "CONFIRMED_AFFECTED" and new_match_classification == "CONFIRMED_AFFECTED":
        return AlertTransition(
            event_type="ALERT_ESCALATED",
            trigger_reason="ESCALATED_TO_CONFIRMED",
            transition_direction="ESCALATED",
            transition_reason=f"Finding promoted from {old_match_classification} to CONFIRMED_AFFECTED ({old_priority}->{new_priority})",
            old_priority=old_priority,
            new_priority=new_priority,
            old_risk_score=old_risk_score,
            new_risk_score=new_risk_score,
            is_escalation=True,
        )

    if not bool(old_is_kev) and bool(new_is_kev):
        return AlertTransition(
            event_type="ALERT_ESCALATED",
            trigger_reason="NEW_KEV_STATUS",
            transition_direction="ESCALATED",
            transition_reason=f"CVE added to CISA KEV ({old_priority}->{new_priority})",
            old_priority=old_priority,
            new_priority=new_priority,
            old_risk_score=old_risk_score,
            new_risk_score=new_risk_score,
            is_escalation=True,
        )

    old_r = priority_rank(old_priority)
    new_r = priority_rank(new_priority)
    if new_r < old_r:
        return AlertTransition(
            event_type="ALERT_ESCALATED",
            trigger_reason=f"PRIORITY_ESCALATED_{old_priority}_TO_{new_priority}",
            transition_direction="ESCALATED",
            transition_reason=f"Priority escalated from {old_priority} to {new_priority}",
            old_priority=old_priority,
            new_priority=new_priority,
            old_risk_score=old_risk_score,
            new_risk_score=new_risk_score,
            is_escalation=True,
        )

    if new_r > old_r:
        return AlertTransition(
            event_type="ALERT_DEESCALATED",
            trigger_reason=f"PRIORITY_DEESCALATED_{old_priority}_TO_{new_priority}",
            transition_direction="DEESCALATED",
            transition_reason=f"Priority de-escalated from {old_priority} to {new_priority}",
            old_priority=old_priority,
            new_priority=new_priority,
            old_risk_score=old_risk_score,
            new_risk_score=new_risk_score,
            is_escalation=False,
        )

    # Same priority rank
    score_changed = (
        old_risk_score is not None
        and new_risk_score is not None
        and abs(float(new_risk_score) - float(old_risk_score)) >= score_epsilon
    )
    if old_match_classification == "CONFIRMED_AFFECTED" and new_match_classification != "CONFIRMED_AFFECTED":
        return AlertTransition(
            event_type="ALERT_DEESCALATED",
            trigger_reason="CLASSIFICATION_DEESCALATED",
            transition_direction="DEESCALATED",
            transition_reason=f"Match classification changed from CONFIRMED_AFFECTED to {new_match_classification}",
            old_priority=old_priority,
            new_priority=new_priority,
            old_risk_score=old_risk_score,
            new_risk_score=new_risk_score,
            is_escalation=False,
        )

    if score_changed:
        old_s = round(float(old_risk_score), 2)
        new_s = round(float(new_risk_score), 2)
        return AlertTransition(
            event_type="RISK_SCORE_UPDATED",
            trigger_reason=f"RISK_SCORE_UPDATED_{old_s}_TO_{new_s}",
            transition_direction="SCORE_UPDATED",
            transition_reason=f"Risk score updated within {new_priority} ({old_s} -> {new_s})",
            old_priority=old_priority,
            new_priority=new_priority,
            old_risk_score=old_s,
            new_risk_score=new_s,
            is_escalation=False,
        )

    return AlertTransition(
        event_type="RISK_SCORE_UPDATED",
        trigger_reason="STATE_UPDATED",
        transition_direction="UNCHANGED",
        transition_reason=f"Alert metadata refreshed at {new_priority}",
        old_priority=old_priority,
        new_priority=new_priority,
        old_risk_score=old_risk_score,
        new_risk_score=new_risk_score,
        is_escalation=False,
    )


def is_escalation_transition(
    *,
    event_type: Optional[str] = None,
    trigger_reason: Optional[str] = None,
    payload_json: Optional[Dict[str, Any]] = None,
) -> bool:
    """Return True strictly for genuine escalations; never for downgrades or score-only updates."""
    ev_u = (event_type or "").strip().upper()
    trig_u = (trigger_reason or "").strip()
    if ev_u in ("ALERT_DEESCALATED", "RISK_SCORE_UPDATED"):
        return False

    if isinstance(payload_json, dict):
        if "is_escalation" in payload_json:
            return bool(payload_json["is_escalation"])
        old_p = payload_json.get("old_priority")
        new_p = payload_json.get("new_priority")
        if old_p and new_p:
            if priority_rank(new_p) > priority_rank(old_p):
                return False
            if priority_rank(new_p) < priority_rank(old_p):
                return True

    if trig_u in ("ESCALATED_TO_CONFIRMED", "NEW_KEV_STATUS"):
        return True
    if trig_u.startswith("PRIORITY_DEESCALATED_") or trig_u.startswith("RISK_SCORE_UPDATED") or trig_u == "CLASSIFICATION_DEESCALATED":
        return False

    parsed = parse_priority_change_reason(trig_u)
    if parsed is not None:
        old_p, new_p = parsed
        return priority_rank(new_p) < priority_rank(old_p)

    return ev_u == "ALERT_ESCALATED"
