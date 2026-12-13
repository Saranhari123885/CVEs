"""Module G: Official WhatsApp Business Platform Cloud API Client, Template Builder & Webhooks."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import logging
import re
import time
from typing import Any, Dict, List, Optional
import uuid

import httpx

from app.core.config import get_settings


logger = logging.getLogger(__name__)


def mask_phone_number(e164: str) -> str:
    s = e164.strip()
    if len(s) <= 4:
        return "****"
    if s.startswith("+91") and len(s) == 13:
        return f"+91-******{s[-4:]}"
    return f"{s[:3]}{'*' * (len(s) - 6)}{s[-3:]}"


def mask_identifier(val: str) -> str:
    s = (val or "").strip()
    if not s:
        return "NOT CONFIGURED"
    if len(s) <= 4:
        return "****"
    return f"***{s[-4:]}"


def sanitize_error_message(msg: Optional[str]) -> Optional[str]:
    if not msg:
        return None
    cleaned = re.sub(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", "Bearer [REDACTED]", msg, flags=re.I)
    cleaned = re.sub(r"\+[1-9]\d{6,14}", "[PHONE_REDACTED]", cleaned)
    return cleaned[:240]


def validate_whatsapp_e164(raw_phone: str) -> str:
    """Validate and normalize international WhatsApp phone number (including +91 Indian format)."""
    cleaned = re.sub(r"[\s\-()]+", "", raw_phone.strip())
    if not cleaned.startswith("+"):
        raise ValueError("Phone number must be in international E.164 format starting with '+' (e.g. +919876543210).")
    if cleaned.startswith("+91"):
        if not re.match(r"^\+91[6-9]\d{9}$", cleaned):
            raise ValueError("Indian WhatsApp number (+91) must have 10 digits starting with 6, 7, 8, or 9 (e.g. +919876543210).")
        return cleaned
    if not re.match(r"^\+[1-9]\d{7,14}$", cleaned):
        raise ValueError("Phone number must be a valid international E.164 number (8 to 15 digits after '+').")
    return cleaned


def hash_phone_number(e164: str) -> str:
    return hashlib.sha256(e164.strip().encode("utf-8")).hexdigest()


def verify_webhook_signature(raw_body: bytes, signature_header: Optional[str], app_secret: str) -> bool:
    """Validate Meta X-Hub-Signature-256 HMAC-SHA256 signature."""
    if not app_secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        app_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


@dataclass
class WhatsAppDeliveryResult:
    success: bool
    mode: str
    delivery_status: str = "FAILED"  # MOCK / NOT SENT, ACCEPTED, SENT, FAILED, AMBIGUOUS_TIMEOUT
    provider_message_id: Optional[str] = None
    error_message: Optional[str] = None
    attempts: int = 1
    api_response: Optional[dict] = None
    template_name: Optional[str] = None


def format_whatsapp_alert_message(
    *,
    alert_uid: str,
    cve_id: str,
    package_name: str,
    severity: str,
    cvss_score: Optional[float],
    is_kev: bool,
    match_classification: str,
    version_verification_status: str,
    priority_level: str,
    short_explanation: str,
    recommended_action: str,
    dashboard_url: str,
) -> str:
    """Format a concise, non-confidential WhatsApp security alert."""
    cvss_str = f"{cvss_score:.1f}" if cvss_score is not None else "Not Published"
    kev_str = "Yes" if is_kev else "No"
    risk_status = "Confirmed" if match_classification == "CONFIRMED_AFFECTED" else "Potential"
    detected_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    status_notice = ""
    if match_classification == "POTENTIAL_MATCH":
        status_notice = "\nNotice: Potential exposure – installed version and affected status not yet verified.\n"

    explanation_trimmed = (short_explanation or "").strip().replace("\n", " ")
    if len(explanation_trimmed) > 200:
        explanation_trimmed = explanation_trimmed[:197] + "..."

    return (
        f"SECURITY ALERT - TECHSTACK CVE WATCH\n\n"
        f"Alert ID: {alert_uid}\n"
        f"Priority: {priority_level} | Severity: {severity}\n"
        f"CVE ID: {cve_id}\n"
        f"Affected Technology: {package_name}\n"
        f"CVSS Score: {cvss_str}\n"
        f"Risk Status: {risk_status} ({match_classification} / {version_verification_status})\n"
        f"Known Exploitation: {kev_str}\n"
        f"Detection Time: {detected_ts}"
        f"{status_notice}\n"
        f"Evidence: {explanation_trimmed}\n\n"
        f"Recommended Action:\n{recommended_action}\n\n"
        f"Open the TechStack CVE Watch dashboard for complete findings: {dashboard_url}/alerts/{alert_uid}"
    )


class WhatsAppCloudClient:
    """Official Meta WhatsApp Business Platform Cloud API sender with strict live-safety gates."""

    def __init__(self, http_client: Optional[httpx.Client] = None, simulate_failure: bool = False):
        self.settings = get_settings()
        self._http_client = http_client
        self.simulate_failure = simulate_failure

    def _build_template_payload(
        self,
        recipient_e164: str,
        template_params: Optional[List[str]],
        fallback_text: str,
    ) -> Dict[str, object]:
        params = template_params or [fallback_text[:900]]
        return {
            "messaging_product": "whatsapp",
            "recipient_type": "individual",
            "to": recipient_e164.lstrip("+"),
            "type": "template",
            "template": {
                "name": self.settings.WHATSAPP_TEMPLATE_NAME,
                "language": {"code": self.settings.WHATSAPP_TEMPLATE_LANG},
                "components": [
                    {
                        "type": "body",
                        "parameters": [{"type": "text", "text": str(p)[:1000]} for p in params],
                    }
                ],
            },
        }

    def send_text_alert(
        self,
        recipient_e164: str,
        message_body: str,
        *,
        is_allowlisted: bool = True,
        template_params: Optional[List[str]] = None,
        max_retries: int = 3,
    ) -> WhatsAppDeliveryResult:
        if not is_allowlisted:
            return WhatsAppDeliveryResult(
                success=False,
                mode=(self.settings.WHATSAPP_MODE or "mock").lower(),
                delivery_status="FAILED",
                error_message="Recipient is disabled or not on the authorized allowlist.",
                attempts=0,
            )

        mode = (self.settings.WHATSAPP_MODE or "mock").lower()
        if mode != "live":
            if self.simulate_failure:
                logger.warning(
                    "[WhatsApp MOCK] Simulated delivery failure to %s",
                    mask_phone_number(recipient_e164),
                )
                return WhatsAppDeliveryResult(
                    success=False,
                    mode="mock",
                    delivery_status="FAILED",
                    error_message="Simulated mock delivery failure for testing.",
                    attempts=1,
                    api_response={"simulated": True, "status": "failed"},
                    template_name=self.settings.WHATSAPP_TEMPLATE_NAME,
                )
            logger.info(
                "[WhatsApp MOCK] Simulated notification for %s (len=%d)",
                mask_phone_number(recipient_e164),
                len(message_body),
            )
            return WhatsAppDeliveryResult(
                success=True,
                mode="mock",
                delivery_status="MOCK / NOT SENT",
                provider_message_id=f"wamid.mock.{uuid.uuid4().hex[:16]}",
                attempts=1,
                api_response={"simulated": True, "status": "MOCK / NOT SENT"},
                template_name=self.settings.WHATSAPP_TEMPLATE_NAME,
            )

        # Live mode safety gates: never silently fall back to mock
        if not self.settings.WHATSAPP_LIVE_AUTHORIZED:
            return WhatsAppDeliveryResult(
                success=False,
                mode="live",
                delivery_status="FAILED",
                error_message="Live WhatsApp messaging blocked: WHATSAPP_LIVE_AUTHORIZED is false.",
                attempts=0,
            )
        if not self.settings.WHATSAPP_PHONE_NUMBER_ID or not self.settings.WHATSAPP_ACCESS_TOKEN:
            return WhatsAppDeliveryResult(
                success=False,
                mode="live",
                delivery_status="FAILED",
                error_message="WhatsApp Cloud API credentials are not configured.",
                attempts=0,
            )
        if not self.settings.WHATSAPP_TEMPLATE_NAME:
            return WhatsAppDeliveryResult(
                success=False,
                mode="live",
                delivery_status="FAILED",
                error_message="Approved WHATSAPP_TEMPLATE_NAME is required for live messaging.",
                attempts=0,
            )

        url = (
            f"https://graph.facebook.com/{self.settings.WHATSAPP_API_VERSION}/"
            f"{self.settings.WHATSAPP_PHONE_NUMBER_ID}/messages"
        )
        headers = {
            "Authorization": f"Bearer {self.settings.WHATSAPP_ACCESS_TOKEN}",
            "Content-Type": "application/json",
        }
        payload = self._build_template_payload(recipient_e164, template_params, message_body)

        close_after = self._http_client is None
        client = self._http_client or httpx.Client(timeout=self.settings.HTTP_TIMEOUT_SECONDS)
        last_err = None
        try:
            for attempt in range(1, max_retries + 1):
                try:
                    resp = client.post(url, headers=headers, json=payload)
                    if resp.status_code in (200, 201):
                        data = resp.json()
                        msg_id = None
                        msg_status = "ACCEPTED"
                        msgs = data.get("messages") or []
                        if msgs:
                            msg_id = msgs[0].get("id")
                            api_st = (msgs[0].get("message_status") or "").lower()
                            if api_st == "sent":
                                msg_status = "SENT"
                            elif api_st == "accepted" or not api_st:
                                msg_status = "ACCEPTED"
                        return WhatsAppDeliveryResult(
                            success=True,
                            mode="live",
                            delivery_status=msg_status,
                            provider_message_id=msg_id,
                            attempts=attempt,
                            api_response={"http_status": resp.status_code, "message_status": msg_status, "id": msg_id},
                            template_name=self.settings.WHATSAPP_TEMPLATE_NAME,
                        )
                    # Rate limit -> honor Retry-After and retry
                    if resp.status_code == 429:
                        wait_s = min(int(resp.headers.get("Retry-After", "2") or 2), 15)
                        last_err = "Meta API rate limit (HTTP 429)"
                        if attempt < max_retries:
                            time.sleep(wait_s)
                            continue
                    # 4xx client rejections (400/401/403/404): do NOT retry blindly
                    elif 400 <= resp.status_code < 500:
                        err_detail = resp.text[:200]
                        try:
                            meta_err = resp.json().get("error", {})
                            err_detail = meta_err.get("message") or err_detail
                        except Exception as exc:
                            logger.debug("Failed to parse Meta API error JSON body: %s", exc)
                        return WhatsAppDeliveryResult(
                            success=False,
                            mode="live",
                            delivery_status="FAILED",
                            error_message=sanitize_error_message(f"Meta API rejected ({resp.status_code}): {err_detail}"),
                            attempts=attempt,
                            template_name=self.settings.WHATSAPP_TEMPLATE_NAME,
                        )
                    else:
                        # 5xx transient server error -> safe to retry
                        last_err = f"Meta API upstream error HTTP {resp.status_code}"
                except httpx.ReadTimeout:
                    # Ambiguous timeout AFTER request may have reached Meta: DO NOT retry to avoid duplicates!
                    return WhatsAppDeliveryResult(
                        success=False,
                        mode="live",
                        delivery_status="AMBIGUOUS_TIMEOUT",
                        error_message="Request timed out awaiting Meta response; retry suppressed to prevent duplicate delivery.",
                        attempts=attempt,
                        template_name=self.settings.WHATSAPP_TEMPLATE_NAME,
                    )
                except (httpx.ConnectError, httpx.ConnectTimeout, httpx.RequestError) as exc:
                    last_err = f"Network connect error: {type(exc).__name__}"

                if attempt < max_retries:
                    time.sleep(min(2 ** (attempt - 1), 4))
            return WhatsAppDeliveryResult(
                success=False,
                mode="live",
                delivery_status="FAILED",
                error_message=sanitize_error_message(last_err or "WhatsApp API delivery failed"),
                attempts=max_retries,
                template_name=self.settings.WHATSAPP_TEMPLATE_NAME,
            )
        finally:
            if close_after:
                client.close()

    def verify_meta_configuration(self) -> Dict[str, Any]:
        """Verify Phone Number ID, Access Token, WABA ID, and template approval against Meta Graph API (read-only)."""
        s = self.settings
        blockers: List[str] = []
        if not s.WHATSAPP_PHONE_NUMBER_ID:
            blockers.append("WHATSAPP_PHONE_NUMBER_ID is missing")
        if not s.WHATSAPP_ACCESS_TOKEN:
            blockers.append("WHATSAPP_ACCESS_TOKEN is missing")
        if not s.WHATSAPP_BUSINESS_ACCOUNT_ID:
            blockers.append("WHATSAPP_BUSINESS_ACCOUNT_ID is missing (required to verify template approval)")
        if blockers:
            return {
                "ready": False,
                "api_version": s.WHATSAPP_API_VERSION,
                "api_version_warning": (
                    "Graph API v21.0 expires on 2027-01-21; consider upgrading to v22.0 or v23.0."
                    if s.WHATSAPP_API_VERSION == "v21.0"
                    else None
                ),
                "sender_verified": False,
                "template_verified": False,
                "blockers": blockers,
            }

        headers = {"Authorization": f"Bearer {s.WHATSAPP_ACCESS_TOKEN}"}
        close_after = self._http_client is None
        client = self._http_client or httpx.Client(timeout=s.HTTP_TIMEOUT_SECONDS)
        sender_info: Dict[str, object] = {}
        template_info: Dict[str, object] = {}
        sender_ok = False
        template_ok = False

        try:
            # 1. Verify Sender Phone Number ID & Access Token
            p_url = f"https://graph.facebook.com/{s.WHATSAPP_API_VERSION}/{s.WHATSAPP_PHONE_NUMBER_ID}"
            p_resp = client.get(p_url, headers=headers, params={"fields": "display_phone_number,verified_name,quality_rating"})
            if p_resp.status_code == 200:
                pdata = p_resp.json()
                sender_ok = True
                disp = str(pdata.get("display_phone_number") or "")
                sender_info = {
                    "verified_name": pdata.get("verified_name"),
                    "quality_rating": pdata.get("quality_rating"),
                    "display_phone_masked": mask_phone_number(re.sub(r"[\s\-()]+", "", disp)) if disp else mask_identifier(s.WHATSAPP_PHONE_NUMBER_ID),
                }
            else:
                blockers.append(sanitize_error_message(f"Sender/Token check failed (HTTP {p_resp.status_code}): {p_resp.text[:160]}") or "Sender check failed")

            # 2. Verify Phone Number ID belongs to configured WABA
            waba_phones_url = f"https://graph.facebook.com/{s.WHATSAPP_API_VERSION}/{s.WHATSAPP_BUSINESS_ACCOUNT_ID}/phone_numbers"
            wp_resp = client.get(waba_phones_url, headers=headers)
            if wp_resp.status_code == 200:
                waba_phone_ids = {str(p.get("id")) for p in wp_resp.json().get("data", []) if p.get("id")}
                if s.WHATSAPP_PHONE_NUMBER_ID not in waba_phone_ids:
                    sender_ok = False
                    blockers.append(
                        f"Phone Number ID ({mask_identifier(s.WHATSAPP_PHONE_NUMBER_ID)}) does not belong to configured WABA ({mask_identifier(s.WHATSAPP_BUSINESS_ACCOUNT_ID)})."
                    )
            else:
                blockers.append(sanitize_error_message(f"WABA phone ownership check failed (HTTP {wp_resp.status_code}): {wp_resp.text[:160]}") or "WABA check failed")

            # 3. Verify Template existence, approval status, language, and 6-parameter body
            t_url = f"https://graph.facebook.com/{s.WHATSAPP_API_VERSION}/{s.WHATSAPP_BUSINESS_ACCOUNT_ID}/message_templates"
            t_resp = client.get(t_url, headers=headers, params={"name": s.WHATSAPP_TEMPLATE_NAME})
            if t_resp.status_code == 200:
                tdata = t_resp.json().get("data", [])
                match_tpl = next(
                    (t for t in tdata if t.get("name") == s.WHATSAPP_TEMPLATE_NAME and t.get("language") == s.WHATSAPP_TEMPLATE_LANG),
                    None,
                )
                if match_tpl is None:
                    blockers.append(
                        f"Template '{s.WHATSAPP_TEMPLATE_NAME}' ({s.WHATSAPP_TEMPLATE_LANG}) was not found in WABA."
                    )
                else:
                    tpl_status = (match_tpl.get("status") or "UNKNOWN").upper()
                    body_comp = next((c for c in match_tpl.get("components", []) if c.get("type") == "BODY"), {})
                    body_text = body_comp.get("text", "")
                    placeholders = sorted(set(re.findall(r"\{\{(\d+)\}\}", body_text)))
                    template_info = {
                        "name": match_tpl.get("name"),
                        "language": match_tpl.get("language"),
                        "status": tpl_status,
                        "parameter_count": len(placeholders),
                    }
                    if tpl_status != "APPROVED":
                        blockers.append(f"Template '{s.WHATSAPP_TEMPLATE_NAME}' status is '{tpl_status}' (must be APPROVED).")
                    elif len(placeholders) < 6:
                        blockers.append(
                            f"Template '{s.WHATSAPP_TEMPLATE_NAME}' has {len(placeholders)} body variables; expected 6 ({{{{1}}}}..{{{{6}}}})."
                        )
                    else:
                        template_ok = True
            else:
                blockers.append(sanitize_error_message(f"Template lookup failed (HTTP {t_resp.status_code}): {t_resp.text[:160]}") or "Template lookup failed")

        except httpx.RequestError as exc:
            blockers.append(f"Network error contacting Meta Graph API: {type(exc).__name__}")
        finally:
            if close_after:
                client.close()

        return {
            "ready": sender_ok and template_ok and not blockers,
            "api_version": s.WHATSAPP_API_VERSION,
            "api_version_warning": (
                "Graph API v21.0 expires on 2027-01-21; consider upgrading to v22.0 or v23.0."
                if s.WHATSAPP_API_VERSION == "v21.0"
                else None
            ),
            "sender_verified": sender_ok,
            "sender_info": sender_info,
            "template_verified": template_ok,
            "template_info": template_info,
            "blockers": blockers,
        }
