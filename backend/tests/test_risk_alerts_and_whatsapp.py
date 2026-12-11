"""Tests for Risk Prioritization, Alert Deduplication, KEV Escalation, and WhatsApp Delivery."""

import httpx
from sqlalchemy import func, select

from app.collectors.base import NormalizedAffectedProduct, NormalizedCVE, upsert_normalized_cve
from app.matching.engine import run_matching_engine
from app.models.alerts import Alert, AlertDelivery, SecurityRecipient
from app.models.cve import CVE
from app.notifications.alert_service import process_alerts_and_notifications
from app.notifications.whatsapp import WhatsAppCloudClient, hash_phone_number, mask_phone_number
from app.risk.engine import run_risk_prioritization
from app.services.inventory_importer import import_inventory_bytes


def test_alert_deduplication_kev_escalation_and_whatsapp_mock(db_session):
    import_inventory_bytes(db_session, b"openssl\n", "inv.txt")
    phone = "+15550001111"
    db_session.add(
        SecurityRecipient(
            full_name="SOC Lead",
            role_title="Security Analyst",
            whatsapp_number_masked=mask_phone_number(phone),
            whatsapp_number_hash=hash_phone_number(phone),
            whatsapp_number_e164=phone,
            min_priority="P3",
            is_allowlisted=True,
        )
    )

    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-TEST-2099-0010",
            title="[SYNTHETIC TEST FIXTURE] OpenSSL medium advisory",
            description="Synthetic advisory for deduplication and KEV escalation testing.",
            primary_source_name="NVD",
            cvss_score=6.5,
            severity="MEDIUM",
            is_kev=False,
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor="openssl",
                    product="openssl",
                    package_name="openssl",
                    ecosystem="CPE",
                    version_end_excluding="3.0.14",
                )
            ],
        ),
    )
    db_session.commit()

    run_matching_engine(db_session)
    run_risk_prioritization(db_session)
    res1 = process_alerts_and_notifications(db_session)
    db_session.commit()

    assert res1["alerts_created"] == 1
    assert res1["notifications_sent"] == 1

    # Verify required potential-exposure phrasing in WhatsApp message
    delivery = db_session.scalar(select(AlertDelivery))
    assert "Potential exposure – installed version and affected status not yet verified." in delivery.rendered_message
    assert "CVE-TEST-2099-0010" in delivery.rendered_message

    # Re-running with unchanged state MUST NOT send duplicate WhatsApp messages
    res2 = process_alerts_and_notifications(db_session)
    db_session.commit()
    assert res2["alerts_created"] == 0
    assert res2["alerts_deduped"] == 1
    assert res2["notifications_sent"] == 0

    # Now CVE gets added to CISA KEV -> should escalate & trigger a new alert!
    cve = db_session.scalar(select(CVE).where(CVE.cve_id == "CVE-TEST-2099-0010"))
    cve.is_kev = True
    cve.cvss_score = 9.1
    cve.severity = "CRITICAL"
    db_session.commit()

    run_risk_prioritization(db_session)
    res3 = process_alerts_and_notifications(db_session)
    db_session.commit()

    assert res3["alerts_created"] == 1
    assert res3["notifications_sent"] == 1
    alerts = db_session.scalars(select(Alert).order_by(Alert.id)).all()
    assert len(alerts) == 2
    assert alerts[1].trigger_reason == "NEW_KEV_STATUS"


def test_whatsapp_delivery_failure_and_retry(db_session, monkeypatch):
    import_inventory_bytes(db_session, b"apache2\n", "inv.txt")
    phone = "+15550002222"
    db_session.add(
        SecurityRecipient(
            full_name="On-Call Admin",
            role_title="Administrator",
            whatsapp_number_masked=mask_phone_number(phone),
            whatsapp_number_hash=hash_phone_number(phone),
            whatsapp_number_e164=phone,
            min_priority="P2",
            is_allowlisted=True,
        )
    )
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-TEST-2099-0011",
            title="[SYNTHETIC TEST FIXTURE] Apache HTTP Server high advisory",
            description="Synthetic advisory for notification retry test.",
            primary_source_name="NVD",
            cvss_score=8.8,
            severity="HIGH",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor="apache",
                    product="http_server",
                    package_name="apache2",
                    ecosystem="CPE",
                    version_end_excluding="2.4.60",
                )
            ],
        ),
    )
    db_session.commit()

    run_matching_engine(db_session)
    run_risk_prioritization(db_session)

    # Simulate live WhatsApp failure (HTTP 500)
    monkeypatch.setenv("WHATSAPP_MODE", "live")
    monkeypatch.setenv("WHATSAPP_LIVE_AUTHORIZED", "true")
    monkeypatch.setenv("WHATSAPP_PHONE_NUMBER_ID", "12345")
    monkeypatch.setenv("WHATSAPP_ACCESS_TOKEN", "test-token")
    from app.core.config import get_settings
    get_settings.cache_clear()
    try:
        failing_transport = httpx.MockTransport(lambda req: httpx.Response(500, json={"error": "upstream down"}))
        live_client = WhatsAppCloudClient(http_client=httpx.Client(transport=failing_transport))

        res_fail = process_alerts_and_notifications(db_session, whatsapp_client=live_client)
        db_session.commit()
        assert res_fail["notifications_failed"] == 1
        assert db_session.scalar(select(AlertDelivery)).status == "FAILED"

        # Now recover with 200 OK transport and verify retry succeeds without creating a duplicate alert
        ok_transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"messages": [{"id": "wamid.recovered.1"}]}))
        ok_client = WhatsAppCloudClient(http_client=httpx.Client(transport=ok_transport))

        res_ok = process_alerts_and_notifications(db_session, whatsapp_client=ok_client)
        db_session.commit()
        assert res_ok["alerts_created"] == 0
        assert res_ok["notifications_sent"] == 1
        assert db_session.scalar(select(func.count(Alert.id))) == 1
        assert db_session.scalar(select(AlertDelivery)).status == "ACCEPTED"
    finally:
        monkeypatch.setenv("WHATSAPP_MODE", "mock")
        monkeypatch.setenv("WHATSAPP_LIVE_AUTHORIZED", "false")
        get_settings.cache_clear()


def test_whatsapp_live_gate_and_mock_failure_simulation():
    # Live mode without WHATSAPP_LIVE_AUTHORIZED=true must be blocked
    c_blocked = WhatsAppCloudClient()
    c_blocked.settings.WHATSAPP_MODE = "live"
    c_blocked.settings.WHATSAPP_LIVE_AUTHORIZED = False
    res_blk = c_blocked.send_text_alert("+15550003333", "test")
    assert res_blk.success is False
    assert "WHATSAPP_LIVE_AUTHORIZED" in (res_blk.error_message or "")

    # Mock simulated failure mode
    c_mock_fail = WhatsAppCloudClient(simulate_failure=True)
    c_mock_fail.settings.WHATSAPP_MODE = "mock"
    res_mf = c_mock_fail.send_text_alert("+15550003333", "test")
    assert res_mf.success is False
    assert res_mf.mode == "mock"

