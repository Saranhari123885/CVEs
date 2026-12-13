"""Regression and safety tests for notification transitions, orthogonal CVSS provenance/consistency, risk gating, and dry-run evaluation."""

from datetime import datetime, timedelta, timezone
import httpx
from sqlalchemy import select

from app.collectors.base import (
    NormalizedAffectedProduct,
    NormalizedCVE,
    upsert_normalized_cve_with_outcome,
)
from app.collectors.cvss_utils import (
    CONSISTENCY_CONFLICTED,
    CONSISTENCY_CONSISTENT,
    CONSISTENCY_NOT_COMPARABLE,
    NormalizedCVSSMetric,
    PROVENANCE_INFERRED,
    PROVENANCE_UNKNOWN,
    PROVENANCE_VERIFIED,
    calculate_cvss3_base_score,
    reconcile_cvss_provenance,
    summarize_cvss_provenance,
)
from app.collectors.nvd import NVDCollector
from app.models.alerts import Alert
from app.models.cve import CVE, CVECVSSMetric
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.notifications import NotificationOutboxEvent
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.notifications.alert_service import process_alerts_and_notifications
from app.notifications.transition import classify_alert_transition, is_escalation_transition
from app.risk.engine import compute_risk_for_match, evaluate_risk_reassessment_dry_run, resolve_risk_cvss_evidence
from app.services.realtime_notifications import process_pending_outbox_events
from app.services.telegram_service import TelegramBotClient


def _seed_tech(db, name: str = "demo-pkg") -> Technology:
    tech = Technology(
        original_name=name,
        normalized_name=name.lower(),
        installed_version="UNKNOWN",
        os_release="UNKNOWN",
        asset_criticality="UNKNOWN",
        exposure_status="UNKNOWN",
    )
    db.add(tech)
    db.flush()
    return tech


def _seed_match(db, cve: CVE, tech: Technology, *, classification: str = "POTENTIAL_MATCH") -> TechnologyCVEMatch:
    m = TechnologyCVEMatch(
        technology_id=tech.id,
        cve_pk=cve.id,
        match_classification=classification,
        match_method="EXACT_PACKAGE",
        version_verification_status="MISSING_INSTALLED_VERSION" if classification == "POTENTIAL_MATCH" else "AFFECTED_RANGE_MATCH",
        match_confidence_score=0.9 if classification == "CONFIRMED_AFFECTED" else 0.72,
        rationale="Test fixture match",
        evidence_json={"source": "test"},
    )
    db.add(m)
    db.flush()
    return m


def _seed_approved_tg(db, chat_id: str = "99887766") -> TelegramRecipient:
    rec = TelegramRecipient(
        full_name="SecOps Reviewer",
        role_title="SOC",
        telegram_chat_id=chat_id,
        status="APPROVED",
        is_active=True,
        min_priority="P4",
    )
    db.add(rec)
    db.flush()
    return rec


def test_priority_transition_classifications_and_metadata(db_session):
    """Verify (1) escalations, (2) de-escalations, and (3) score-only updates classify explicitly."""
    for old_p, new_p in (("P4", "P3"), ("P3", "P2"), ("P2", "P1"), ("P4", "P1")):
        tr = classify_alert_transition(
            has_prior_alert=True,
            old_priority=old_p,
            new_priority=new_p,
            old_risk_score=16.4,
            new_risk_score=32.0,
        )
        assert tr.event_type == "ALERT_ESCALATED"
        assert tr.is_escalation is True
        assert tr.old_priority == old_p
        assert tr.new_priority == new_p
        assert tr.transition_direction == "ESCALATED"

    for old_p, new_p in (("P1", "P2"), ("P2", "P3"), ("P3", "P4"), ("P1", "P4")):
        tr = classify_alert_transition(
            has_prior_alert=True,
            old_priority=old_p,
            new_priority=new_p,
            old_risk_score=40.0,
            new_risk_score=20.0,
        )
        assert tr.event_type == "ALERT_DEESCALATED"
        assert tr.is_escalation is False
        assert tr.transition_direction == "DEESCALATED"
        assert is_escalation_transition(event_type=tr.event_type, trigger_reason=tr.trigger_reason) is False

    # Legacy downgraded string must NEVER be considered an escalation
    assert is_escalation_transition(event_type="ALERT_ESCALATED", trigger_reason="PRIORITY_CHANGED_P2_TO_P3") is False
    assert is_escalation_transition(event_type="ALERT_ESCALATED", trigger_reason="PRIORITY_CHANGED_P4_TO_P3") is True

    # Same priority with score change = RISK_SCORE_UPDATED
    tr_score = classify_alert_transition(
        has_prior_alert=True,
        old_priority="P2",
        new_priority="P2",
        old_risk_score=31.57,
        new_risk_score=36.08,
    )
    assert tr_score.event_type == "RISK_SCORE_UPDATED"
    assert tr_score.is_escalation is False
    assert tr_score.transition_direction == "SCORE_UPDATED"
    assert "31.57" in tr_score.transition_reason and "36.08" in tr_score.transition_reason


def test_alert_transitions_and_48h_recency_gate(db_session):
    """Verify (4) genuine escalation bypasses 48h window, (5) downgrade obeys 48h gate, (3) score-only & (15) dedupe."""
    now = datetime.now(timezone.utc)
    sent_calls = []

    def _tg_handler(req: httpx.Request) -> httpx.Response:
        sent_calls.append(req.url.path)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": len(sent_calls) + 100}})

    tg_client = TelegramBotClient(
        bot_token="999:test-token",
        enabled=True,
        transport=httpx.MockTransport(_tg_handler),
    )
    _seed_approved_tg(db_session, "11223344")

    # Old CVE (>48h) with existing P2 alert -> downgrade to P3 MUST NOT bypass 48h gate or page Telegram
    tech_old = _seed_tech(db_session, "hplip-test")
    cve_old = CVE(
        cve_id="CVE-TEST-2025-9001",
        title="Old CVE downgrade test",
        description="Published 10 days ago",
        cvss_score=6.8,
        cvss_version="3.1",
        severity="MEDIUM",
        published_at=now - timedelta(days=10),
        last_modified_at=now - timedelta(days=9),
        primary_source_name="REDHAT_RHSA",
    )
    db_session.add(cve_old)
    db_session.flush()
    m_old = _seed_match(db_session, cve_old, tech_old)
    prior_al = Alert(
        alert_uid="ALT-OLD-P2",
        fingerprint="fp-old-p2",
        match_id=m_old.id,
        cve_id=cve_old.cve_id,
        technology_name=tech_old.original_name,
        priority_level="P2",
        match_classification="POTENTIAL_MATCH",
        is_kev=False,
        status="OPEN",
        trigger_reason="NEW_MATCH",
        summary_payload={"risk_score": 35.26},
    )
    db_session.add(prior_al)
    ra_old = RiskAssessment(
        match_id=m_old.id,
        priority_level="P3",
        priority_label="Medium",
        risk_score=27.88,
        factors_json={},
        rationale="Downgraded P2 -> P3",
    )
    db_session.add(ra_old)
    db_session.commit()

    res_down_old = process_alerts_and_notifications(db_session, telegram_client=tg_client, async_outbox=True)
    db_session.commit()
    assert res_down_old["alerts_created"] == 1
    assert res_down_old["outbox_events_created"] == 0  # blocked by 48h recency gate!
    down_alert = db_session.scalars(select(Alert).where(Alert.cve_id == cve_old.cve_id).order_by(Alert.id.desc())).first()
    assert down_alert.trigger_reason == "PRIORITY_DEESCALATED_P2_TO_P3"

    # Now simulate genuine escalation P3 -> P2 on an old (>48h) CVE: MUST create ALERT_ESCALATED and dispatch
    cve_old.cvss_score = 7.8
    cve_old.severity = "HIGH"
    ra_old.priority_level = "P2"
    ra_old.risk_score = 36.0
    db_session.commit()
    res_up_old = process_alerts_and_notifications(db_session, telegram_client=tg_client, async_outbox=False)
    db_session.commit()
    assert res_up_old["alerts_created"] == 1
    assert res_up_old["outbox_events_created"] == 1
    assert res_up_old["telegram_sent"] == 1
    up_ev = db_session.scalars(select(NotificationOutboxEvent).where(NotificationOutboxEvent.cve_id == cve_old.cve_id).order_by(NotificationOutboxEvent.id.desc())).first()
    assert up_ev.event_type == "ALERT_ESCALATED"
    assert up_ev.payload_json["old_priority"] == "P3"
    assert up_ev.payload_json["new_priority"] == "P2"
    assert up_ev.payload_json["is_escalation"] is True

    # Score-only update on same priority (36.0 -> 39.5 at P2): creates RISK_SCORE_UPDATED outbox, zero new alerts, zero external sends, idempotent on retry
    ra_old.risk_score = 39.5
    db_session.commit()
    sent_before = len(sent_calls)
    res_score1 = process_alerts_and_notifications(db_session, telegram_client=tg_client, async_outbox=False)
    db_session.commit()
    assert res_score1["alerts_created"] == 0
    assert res_score1["outbox_events_created"] == 1
    assert res_score1["telegram_sent"] == 0
    assert len(sent_calls) == sent_before
    score_ev = db_session.scalars(select(NotificationOutboxEvent).order_by(NotificationOutboxEvent.id.desc())).first()
    assert score_ev.event_type == "RISK_SCORE_UPDATED"
    assert score_ev.payload_json["is_escalation"] is False
    assert score_ev.payload_json["old_risk_score"] == 36.0
    assert score_ev.payload_json["new_risk_score"] == 39.5

    # Re-run unchanged: complete idempotency
    res_score2 = process_alerts_and_notifications(db_session, telegram_client=tg_client, async_outbox=False)
    assert res_score2["alerts_created"] == 0
    assert res_score2["outbox_events_created"] == 0
    assert len(sent_calls) == sent_before

    # Recent (<48h) CVE downgrade P1 -> P2 and score-only update check: creates ALERT_DEESCALATED, never labeled ALERT_ESCALATED
    tech_new = _seed_tech(db_session, "recent-pkg")
    cve_new = CVE(
        cve_id="CVE-TEST-2026-9002",
        title="Recent CVE downgrade",
        description="Published 2 hours ago",
        cvss_score=7.5,
        cvss_version="3.1",
        severity="HIGH",
        published_at=now - timedelta(hours=2),
        last_modified_at=now - timedelta(hours=1),
        primary_source_name="NVD",
    )
    db_session.add(cve_new)
    db_session.flush()
    m_new = _seed_match(db_session, cve_new, tech_new)
    db_session.add(
        Alert(
            alert_uid="ALT-REC-P1",
            fingerprint="fp-rec-p1",
            match_id=m_new.id,
            cve_id=cve_new.cve_id,
            technology_name=tech_new.original_name,
            priority_level="P1",
            match_classification="POTENTIAL_MATCH",
            is_kev=False,
            status="OPEN",
            trigger_reason="NEW_MATCH",
            summary_payload={"risk_score": 50.0},
        )
    )
    db_session.add(
        RiskAssessment(
            match_id=m_new.id,
            priority_level="P2",
            priority_label="High",
            risk_score=31.0,
            factors_json={},
            rationale="Downgrade inside 48h",
        )
    )
    db_session.commit()
    res_rec_down = process_alerts_and_notifications(db_session, telegram_client=tg_client, async_outbox=True)
    db_session.commit()
    assert res_rec_down["alerts_created"] == 1
    assert res_rec_down["outbox_events_created"] == 1
    rec_ev = db_session.scalars(select(NotificationOutboxEvent).where(NotificationOutboxEvent.cve_id == cve_new.cve_id)).first()
    assert rec_ev.event_type == "ALERT_DEESCALATED"
    assert rec_ev.payload_json["old_priority"] == "P1"
    assert rec_ev.payload_json["new_priority"] == "P2"
    assert rec_ev.payload_json["is_escalation"] is False

    # Genuine escalation inside 48h window -> ALERT_ESCALATED and dispatched once without duplicates
    ra_rec = db_session.scalar(select(RiskAssessment).where(RiskAssessment.match_id == m_new.id))
    ra_rec.priority_level = "P1"
    ra_rec.risk_score = 52.0
    db_session.commit()
    # Mark P1 fp different via CONFIRMED promotion so a distinct escalation alert is tested
    m_new.match_classification = "CONFIRMED_AFFECTED"
    db_session.commit()
    res_rec_up = process_alerts_and_notifications(db_session, telegram_client=tg_client, async_outbox=False)
    db_session.commit()
    assert res_rec_up["alerts_created"] == 1
    assert res_rec_up["telegram_sent"] >= 1
    # Re-run dispatch -> duplicate prevention
    deliv_count_before = len(db_session.scalars(select(NotificationDelivery)).all())
    res_dup = process_pending_outbox_events(db_session, telegram_client=tg_client)
    assert res_dup["events_processed"] == 0
    assert len(db_session.scalars(select(NotificationDelivery)).all()) == deliv_count_before


def test_provenance_gating_conflict_fallback_kev_and_match_classification(db_session):
    """Verify (6-14) provenance gating: UNKNOWN, INFERRED, VERIFIED, conflicts, missing scores, v3.1/v4.0 fallback, KEV, POTENTIAL vs CONFIRMED."""
    tech = _seed_tech(db_session, "gate-pkg")

    # (6) UNKNOWN provenance + (12) KEV evidence preserved independently
    cve_unk_kev = CVE(
        cve_id="CVE-TEST-2026-8001",
        title="UNKNOWN provenance with KEV",
        description="KEV CVE with unverified score",
        cvss_score=8.8,
        cvss_version="3.1",
        severity="HIGH",
        is_kev=True,
        primary_source_name="DEBIAN_TRACKER",
    )
    db_session.add(cve_unk_kev)
    db_session.flush()
    db_session.add(
        CVECVSSMetric(
            cve_pk=cve_unk_kev.id,
            cvss_version="3.1",
            source_name="DEBIAN_TRACKER",
            metric_type="Primary",
            base_score=8.8,
            severity="HIGH",
            provenance_status=PROVENANCE_UNKNOWN,
            consistency_status=CONSISTENCY_NOT_COMPARABLE,
        )
    )
    db_session.flush()
    m_unk_pot = _seed_match(db_session, cve_unk_kev, tech, classification="POTENTIAL_MATCH")
    m_unk_conf = _seed_match(db_session, cve_unk_kev, _seed_tech(db_session, "gate-pkg-conf"), classification="CONFIRMED_AFFECTED")

    ev_unk = resolve_risk_cvss_evidence(cve_unk_kev)
    assert ev_unk.evidence_status == "INSUFFICIENT_UNKNOWN_PROVENANCE"
    assert ev_unk.review_required is True
    assert ev_unk.cvss_score is None  # UNKNOWN metric excluded from numeric CVSS!
    assert len(ev_unk.excluded_unknown_metrics) == 1

    # KEV + UNKNOWN CVSS + POTENTIAL_MATCH stays P2 (never P1 from unverified 8.8!)
    rk_pot = compute_risk_for_match(m_unk_pot, cve_unk_kev, tech)
    assert rk_pot["priority_level"] == "P2"
    assert rk_pot["factors"]["evidence_status"] == "INSUFFICIENT_UNKNOWN_PROVENANCE"
    assert rk_pot["factors"]["review_required"] is True

    # KEV + CONFIRMED_AFFECTED -> P1 independently of missing/excluded CVSS
    rk_conf = compute_risk_for_match(m_unk_conf, cve_unk_kev, tech)
    assert rk_conf["priority_level"] == "P1"

    # (7) INFERRED provenance retains uncertainty
    cve_inf = CVE(
        cve_id="CVE-TEST-2026-8002",
        title="INFERRED metric CVE",
        description="Historical inferred score",
        cvss_score=7.8,
        cvss_version="3.1",
        severity="HIGH",
        is_kev=False,
        primary_source_name="MSRC",
    )
    db_session.add(cve_inf)
    db_session.flush()
    db_session.add(
        CVECVSSMetric(
            cve_pk=cve_inf.id,
            cvss_version="3.1",
            source_name="MSRC",
            metric_type="Vendor",
            base_score=7.8,
            severity="HIGH",
            provenance_status=PROVENANCE_INFERRED,
            consistency_status=CONSISTENCY_NOT_COMPARABLE,
        )
    )
    db_session.flush()
    m_inf = _seed_match(db_session, cve_inf, tech, classification="POTENTIAL_MATCH")
    rk_inf = compute_risk_for_match(m_inf, cve_inf, tech)
    assert rk_inf["factors"]["evidence_status"] == "INFERRED_UNCERTAIN"
    assert rk_inf["factors"]["cvss_provenance"] == "INFERRED"
    assert rk_inf["factors"]["review_required"] is True
    assert "INFERRED" in rk_inf["rationale"]

    # (8) VERIFIED + (9) Conflicting VERIFIED scores: precedence wins (NOT arbitrary max/min!) and VERIFIED stays VERIFIED
    cve_conf = CVE(
        cve_id="CVE-TEST-2026-8003",
        title="Conflicted precedent test",
        description="NVD 7.5 vs Red Hat 9.8 verifies precedence over max()",
        severity="HIGH",
        primary_source_name="NVD",
    )
    db_session.add(cve_conf)
    db_session.flush()
    db_session.add_all(
        [
            CVECVSSMetric(
                cve_pk=cve_conf.id,
                cvss_version="3.1",
                source_name="NVD",
                metric_type="Primary",
                base_score=7.5,
                severity="HIGH",
                provenance_status=PROVENANCE_VERIFIED,
                consistency_status=CONSISTENCY_CONFLICTED,
            ),
            CVECVSSMetric(
                cve_pk=cve_conf.id,
                cvss_version="3.1",
                source_name="REDHAT_RHSA",
                metric_type="Vendor",
                base_score=9.8,
                severity="CRITICAL",
                provenance_status=PROVENANCE_VERIFIED,
                consistency_status=CONSISTENCY_CONFLICTED,
            ),
        ]
    )
    db_session.flush()
    ev_conf = resolve_risk_cvss_evidence(cve_conf)
    assert ev_conf.cvss_score == 7.5  # NVD precedence over REDHAT_RHSA, not arbitrary max (9.8)!
    assert ev_conf.cvss_source == "NVD"
    assert ev_conf.selected_provenance == PROVENANCE_VERIFIED
    assert ev_conf.selected_consistency == CONSISTENCY_CONFLICTED
    assert ev_conf.evidence_status == "VERIFIED_WITH_CONFLICT"
    assert ev_conf.review_required is True
    assert ev_conf.has_conflict is True
    assert len(ev_conf.conflict_details) == 2

    # (10) Missing CVSS + (11) CVSS 3.1 vs 4.0 fallback + (13 vs 14) POTENTIAL_MATCH vs CONFIRMED_AFFECTED
    cve_missing = CVE(cve_id="CVE-TEST-2026-8004", title="No CVSS", description="Missing", severity="UNKNOWN", primary_source_name="NVD")
    db_session.add(cve_missing)
    db_session.flush()
    m_miss = _seed_match(db_session, cve_missing, tech)
    rk_miss = compute_risk_for_match(m_miss, cve_missing, tech)
    assert rk_miss["factors"]["evidence_status"] == "MISSING_CVSS"
    assert rk_miss["factors"]["review_required"] is True
    assert rk_miss["priority_level"] == "P4"

    cve_v4 = CVE(cve_id="CVE-TEST-2026-8005", title="v4 only", description="v4.0 fallback", severity="CRITICAL", primary_source_name="NVD")
    db_session.add(cve_v4)
    db_session.flush()
    db_session.add(
        CVECVSSMetric(
            cve_pk=cve_v4.id,
            cvss_version="4.0",
            source_name="NVD",
            metric_type="Primary",
            base_score=9.3,
            severity="CRITICAL",
            provenance_status=PROVENANCE_VERIFIED,
            consistency_status=CONSISTENCY_NOT_COMPARABLE,
        )
    )
    db_session.flush()
    m_v4_pot = _seed_match(db_session, cve_v4, tech, classification="POTENTIAL_MATCH")
    m_v4_conf = _seed_match(db_session, cve_v4, _seed_tech(db_session, "gate-pkg-v4-conf"), classification="CONFIRMED_AFFECTED")
    rk_v4_pot = compute_risk_for_match(m_v4_pot, cve_v4, tech)
    rk_v4_conf = compute_risk_for_match(m_v4_conf, cve_v4, tech)
    assert rk_v4_pot["factors"]["evidence_status"] == "VERIFIED"
    assert rk_v4_pot["factors"]["review_required"] is False
    assert rk_v4_pot["factors"]["cvss_version"] == "4.0"
    assert rk_v4_pot["priority_level"] == "P2"  # POTENTIAL_MATCH never P1 on CVSS alone
    assert rk_v4_conf["priority_level"] == "P1"  # CONFIRMED_AFFECTED + 9.3 >= 9.0 -> P1
    assert rk_v4_conf["risk_score"] > rk_v4_pot["risk_score"]


def test_orthogonal_provenance_idempotency_and_dry_run_read_only(db_session):
    """Verify (9) CVE-2026-147502 stays VERIFIED+CONFLICTED, (16) repeated ingestion idempotency, and Phase 5 dry-run zero writes."""
    nvd_item = NormalizedCVE(
        cve_id="CVE-2026-147502",
        primary_source_name="NVD",
        title="NFS-Ganesha",
        description="Upstream NVD + Red Hat disagreement fixture",
        raw_payload={"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}},
        cvss_metrics=[
            NormalizedCVSSMetric(cvss_version="3.1", source_name="NVD", metric_type="Secondary", base_score=9.8, severity="CRITICAL", vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", provenance_status=PROVENANCE_VERIFIED),
            NormalizedCVSSMetric(cvss_version="4.0", source_name="NVD", metric_type="Secondary", base_score=9.3, severity="CRITICAL", vector_string="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", provenance_status=PROVENANCE_VERIFIED),
        ],
    )
    rh_item = NormalizedCVE(
        cve_id="CVE-2026-147502",
        primary_source_name="REDHAT_RHSA",
        title="NFS-Ganesha",
        description="Red Hat 7.5 scoring",
        raw_payload={"cvss3": {"cvss3_base_score": "7.5", "cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
        cvss_metrics=[
            NormalizedCVSSMetric(cvss_version="3.1", source_name="REDHAT_RHSA", metric_type="Vendor", base_score=7.5, severity="HIGH", vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", provenance_status=PROVENANCE_VERIFIED),
        ],
    )

    cve, out1 = upsert_normalized_cve_with_outcome(db_session, nvd_item)
    cve, out2 = upsert_normalized_cve_with_outcome(db_session, rh_item)
    db_session.commit()
    assert out1 == "INSERTED"
    assert out2 == "UPDATED"

    # (16) Repeated identical ingestion must be DEDUPED and create zero extra metrics
    cve, out3 = upsert_normalized_cve_with_outcome(db_session, rh_item)
    db_session.commit()
    assert out3 == "DEDUPED"

    rows = db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == cve.id)).all()
    assert len(rows) == 3
    for r in rows:
        assert r.provenance_status == PROVENANCE_VERIFIED
        if r.cvss_version == "3.1":
            assert r.consistency_status == CONSISTENCY_CONFLICTED
        else:
            assert r.consistency_status == CONSISTENCY_NOT_COMPARABLE

    summary = summarize_cvss_provenance(reconcile_cvss_provenance([NormalizedCVSSMetric(cvss_version=r.cvss_version, source_name=r.source_name, metric_type=r.metric_type, base_score=r.base_score, severity=r.severity, vector_string=r.vector_string, provenance_status=r.provenance_status, consistency_status=r.consistency_status) for r in rows]))
    assert summary["overall_status"] == PROVENANCE_VERIFIED
    assert summary["consistency_status"] == CONSISTENCY_CONFLICTED
    assert summary["has_conflict"] is True

    # Verify read-only dry-run evaluator compares stored vs hypothetical without mutating DB
    tech = _seed_tech(db_session, "nfs-ganesha")
    m = _seed_match(db_session, cve, tech)
    db_session.add(
        RiskAssessment(
            match_id=m.id,
            priority_level="P4",
            priority_label="Low",
            risk_score=16.4,
            factors_json={},
            rationale="Stale assessment before conflict metric",
        )
    )
    db_session.commit()

    dry = evaluate_risk_reassessment_dry_run(db_session)
    assert dry["total_evaluated"] == 1
    assert dry["diff_count"] == 1
    assert dry["review_required_count"] == 1
    assert dry["diffs"][0]["has_conflict"] is True
    assert dry["diffs"][0]["selected_provenance"] == PROVENANCE_VERIFIED
    assert dry["diffs"][0]["selected_consistency"] == CONSISTENCY_CONFLICTED
    assert db_session.scalar(select(RiskAssessment).where(RiskAssessment.match_id == m.id)).priority_level == "P4"
    assert len(db_session.scalars(select(Alert)).all()) == 0
    assert len(db_session.scalars(select(NotificationOutboxEvent)).all()) == 0


def test_cvss3_base_calculator_and_targeted_nvd_recovery(db_session):
    """Verify deterministic CVSS v3.x Base Score calculation and NVDCollector.collect_cve_ids idempotency."""
    assert calculate_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert calculate_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:H/I:H/A:H") == 8.4
    assert calculate_cvss3_base_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N") == 5.9
    assert calculate_cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None

    # Seed existing CISA_KEV UNKNOWN metric to confirm NVD recovery adds NVD VERIFIED without deleting KEV row
    kev_cve = CVE(
        cve_id="CVE-TEST-2026-7777",
        title="Synthetic KEV",
        description="Awaiting NVD",
        primary_source_name="CISA_KEV",
        is_kev=True,
        cvss_score=8.1,
        cvss_version="3.1",
        severity="HIGH",
    )
    db_session.add(kev_cve)
    db_session.flush()
    db_session.add(
        CVECVSSMetric(
            cve_pk=kev_cve.id,
            cvss_version="3.1",
            source_name="CISA_KEV",
            metric_type="Primary",
            base_score=8.1,
            severity="HIGH",
            provenance_status=PROVENANCE_UNKNOWN,
            consistency_status=CONSISTENCY_NOT_COMPARABLE,
        )
    )
    db_session.commit()

    def _nvd_handler(req: httpx.Request) -> httpx.Response:
        cid = req.url.params.get("cveId")
        if cid == "CVE-TEST-2026-7777":
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": cid,
                                "descriptions": [{"lang": "en", "value": "Recovered from NVD"}],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "type": "Primary",
                                            "cvssData": {
                                                "baseScore": 8.1,
                                                "baseSeverity": "HIGH",
                                                "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                            },
                                        }
                                    ]
                                },
                            }
                        }
                    ]
                },
            )
        return httpx.Response(200, json={"vulnerabilities": []})

    collector = NVDCollector(client=httpx.Client(transport=httpx.MockTransport(_nvd_handler)))
    res1 = collector.collect_cve_ids(db_session, ["CVE-TEST-2026-7777", "CVE-TEST-MISSING-1"])
    db_session.commit()
    assert res1["found"] == 1
    assert res1["updated"] == 1
    assert res1["not_found"] == ["CVE-TEST-MISSING-1"]

    rows = db_session.scalars(select(CVECVSSMetric).where(CVECVSSMetric.cve_pk == kev_cve.id)).all()
    assert {(r.source_name, r.provenance_status) for r in rows} == {
        ("CISA_KEV", PROVENANCE_UNKNOWN),
        ("NVD", PROVENANCE_VERIFIED),
    }

    # Repeated invocation must be idempotent (DEDUPED)
    res2 = collector.collect_cve_ids(db_session, ["CVE-TEST-2026-7777"])
    assert res2["deduped"] == 1
