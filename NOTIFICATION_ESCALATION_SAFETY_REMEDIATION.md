# Notification Escalation Safety Remediation Report

**Project:** TechStack CVE Watch  
**Scope:** Phase 2 — Priority transition classification, 48-hour recency gate hardening, deduplication, and idempotency.

---

## 1. Root Cause Remediated

- **Previous Defect:** `alert_service.py` generated `trigger_reason = f"PRIORITY_CHANGED_{old}_TO_{new}"` without comparing `PRIORITY_RANK` (`P1=1 .. Informational=5`), and both `alert_service.py`, `realtime_notifications.py`, and `browser_push_service.py` treated every `PRIORITY_CHANGED_*` prefix as `ALERT_ESCALATED` (`is_escalation = True`), allowing priority downgrades (e.g. `P2 -> P3` on `CVE-2026-123980`) to bypass the 48-hour recency gate and `already_sent_cve` deduplication.
- **Score-Only Updates:** Same-priority score updates within a matching fingerprint were silently dropped (`alerts_deduped += 1`) without structured `RISK_SCORE_UPDATED` transition recording or explicit suppression of redundant external alerts.

---

## 2. Implemented Changes

| Module | Remediation Applied |
|---|---|
| `backend/app/notifications/transition.py` | Created single shared transition classifier (`classify_alert_transition`, `is_escalation_transition`, `priority_rank`, `parse_priority_change_reason`). Maps upward transitions (`P4->P3`, `P3->P2`, `P2->P1`), `ESCALATED_TO_CONFIRMED`, and `NEW_KEV_STATUS` to `ALERT_ESCALATED` (`is_escalation=True`); downward transitions (`P1->P2`, `P2->P3`, `P3->P4`, `CLASSIFICATION_DEESCALATED`) to `ALERT_DEESCALATED` (`is_escalation=False`); same-priority score deltas (`>= 0.05`) to `RISK_SCORE_UPDATED` (`is_escalation=False`); and new findings to `ALERT_CREATED`. Also safely parses legacy `PRIORITY_CHANGED_*` strings so stored downgrades evaluate `is_escalation=False`. |
| `backend/app/notifications/alert_service.py` | Replaced raw prefix checks with `classify_alert_transition` and `is_escalation_transition`. Allowed `P3 -> P4` de-escalation transitions when `prior_alerts` exist, recorded `old_priority`, `new_priority`, `old_risk_score`, `transition_direction`, and `transition_reason` in `Alert.summary_payload`, handled score-only updates idempotently on existing fingerprints without creating duplicate `Alert` rows, and fixed naive vs timezone-aware `Alert.created_at` sorting (`_alert_sort_key`). |
| `backend/app/services/realtime_notifications.py` | Updated `enqueue_alert_outbox_events` and `process_outbox_event` to resolve transition metadata cleanly, store `old_priority`, `new_priority`, `old_risk_score`, `new_risk_score`, `transition_direction`, `transition_reason`, and `is_escalation` in `NotificationOutboxEvent.payload_json`, restrict the 48-hour recency bypass strictly to verified escalations (`is_escalation_transition == True`), suppress external Telegram/Push paging on `RISK_SCORE_UPDATED`, and keep `(cve_id, event_type)` batch deduplication across kernel metapackages. |
| `backend/app/services/browser_push_service.py` | Updated `dispatch_browser_push_for_alert` to use `is_escalation_transition(...)`, ensuring downgrades obey per-CVE duplicate-delivery suppression. |

---

## 3. Verification & Test Coverage

- **Regression Suite:** `backend/tests/test_risk_and_notification_safety_remediation.py`
  - Verified `P4->P3`, `P3->P2`, `P2->P1`, `P4->P1` -> `ALERT_ESCALATED` (`is_escalation=True`).
  - Verified `P1->P2`, `P2->P3`, `P3->P4`, `P1->P4` -> `ALERT_DEESCALATED` (`is_escalation=False`).
  - Verified same-priority risk score update (`36.0 -> 39.5` at `P2`) -> `RISK_SCORE_UPDATED`, zero duplicate `Alert` rows, zero external Telegram/Push messages, and full idempotency on repeat runs.
  - Verified `> 48h` CVE downgrade (`P2 -> P3`) is blocked by the 48-hour recency gate (`0` outbox events), while genuine `> 48h` escalation (`P3 -> P2`) and `< 48h` escalation dispatch once cleanly without duplicates.
  - Verified `< 48h` downgrade (`P1 -> P2`) classifies as `ALERT_DEESCALATED` with `is_escalation=False`.
- **Full Backend Suite:** `89 passed, 1 warning in 25.16s` (`python -m pytest -q`).
- **Preserved Production Outbox Events (`359–365`):** Untouched (`status=PENDING`, `attempt_count=0`, `last_error=None`). Zero Telegram or Browser Push notifications were dispatched during this task.

---

## 4. Remaining Limitations

- Historical outbox events `359–364` were generated prior to this remediation (`event_type='ALERT_ESCALATED'`); note that `360–364` carry legacy `PRIORITY_CHANGED_*` payloads and should still be reviewed/drained manually rather than auto-dispatched without inspection.
