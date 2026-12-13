"""Application configuration using Pydantic Settings.

Reads values from environment variables or .env without ever hardcoding
production credentials, phone numbers, or API tokens.
Fails safely in production if mandatory secrets or secure defaults are missing.
"""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]  # techstack-cve-watch/backend
PROJECT_ROOT = BASE_DIR.parent

_INSECURE_SECRET_MARKERS = (
    "CHANGE_ME",
    "LOCAL_DEV",
    "dev-only-insecure",
    "test-secret",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "TechStack CVE Watch"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"  # development | staging | production | test
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # Database
    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'cvewatch.db').as_posix()}"

    # Authentication, Sessions & Password Policy
    JWT_SECRET_KEY: str = "LOCAL_DEV_ONLY_INSECURE_KEY_REPLACE_32B"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    PASSWORD_RESET_TOKEN_TTL_MINUTES: int = 30
    LOGIN_RATE_LIMIT_PER_MINUTE: int = 15
    LOGIN_LOCKOUT_THRESHOLD: int = 5
    LOGIN_LOCKOUT_MINUTES: int = 15
    COOKIE_SECURE: bool = False
    SMTP_ENABLED: bool = False

    # Initial Admin Bootstrap
    BOOTSTRAP_ADMIN_USERNAME: str = "admin"
    BOOTSTRAP_ADMIN_EMAIL: str = "secops@example.internal"
    BOOTSTRAP_ADMIN_PASSWORD: str = "LOCAL_DEV_ChangeMe_2026!"

    # Scheduler & Live Alert Delivery Gate
    SCHEDULER_ENABLED: bool = True
    LIVE_ALERT_DELIVERY_ENABLED: bool = True
    MONITOR_INTERVAL_MINUTES: int = 5
    NOTIFY_ONLY_NEWLY_RELEASED_CVES: bool = True
    NEW_CVE_NOTIFICATION_MAX_AGE_HOURS: int = 48

    # External Intelligence Feeds & Historical Backfill
    NVD_API_KEY: str = ""
    GITHUB_ADVISORY_TOKEN: str = ""
    HTTP_TIMEOUT_SECONDS: int = 30
    LARGE_FEED_TIMEOUT_SECONDS: int = 60
    HTTP_MAX_RETRIES: int = 3
    HISTORICAL_BACKFILL_ENABLED: bool = True
    HISTORICAL_BACKFILL_START_DATE: str = "2024-01-01"
    BACKFILL_MAX_PAGES_PER_CYCLE: int = 5
    OSV_BULK_ECOSYSTEMS: str = "Alpine,PyPI,npm,Go,Maven"

    # WhatsApp Business Platform Cloud API
    WHATSAPP_MODE: str = "mock"  # "mock" or "live"
    WHATSAPP_LIVE_AUTHORIZED: bool = False
    WHATSAPP_API_VERSION: str = "v22.0"
    WHATSAPP_BUSINESS_ACCOUNT_ID: str = ""
    WHATSAPP_PHONE_NUMBER_ID: str = ""
    WHATSAPP_ACCESS_TOKEN: str = ""
    WHATSAPP_APP_SECRET: str = ""
    WHATSAPP_WEBHOOK_VERIFY_TOKEN: str = ""
    WHATSAPP_TEMPLATE_NAME: str = "cve_security_alert"
    WHATSAPP_TEMPLATE_LANG: str = "en_US"
    WHATSAPP_TEMPLATE_APPROVED: bool = False
    WHATSAPP_COOLDOWN_MINUTES: int = 60
    DASHBOARD_PUBLIC_URL: str = "https://cve-watch.internal"

    # Telegram Bot API
    TELEGRAM_ENABLED: bool = False
    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_PARSE_MODE: str = "HTML"
    TELEGRAM_MAX_RETRIES: int = 3
    TELEGRAM_API_BASE_URL: str = "https://api.telegram.org"
    TELEGRAM_ALERT_SEVERITIES: str = "CRITICAL,HIGH"
    TELEGRAM_LINK_TOKEN_TTL_DAYS: int = 90
    NOTIFICATION_TIMEZONE: str = "UTC"

    # Browser Push Notifications (Web Push / VAPID)
    BROWSER_PUSH_ENABLED: bool = False
    VAPID_PUBLIC_KEY: str = ""
    VAPID_PRIVATE_KEY: str = ""
    VAPID_CLAIMS_SUBJECT: str = "mailto:secops@example.internal"

    # Security / CORS / Rate Limiting
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 600

    @field_validator("MONITOR_INTERVAL_MINUTES")
    @classmethod
    def validate_interval(cls, v: int) -> int:
        if v < 1 or v > 1440:
            raise ValueError("MONITOR_INTERVAL_MINUTES must be between 1 and 1440")
        return v

    @field_validator("WHATSAPP_API_VERSION")
    @classmethod
    def validate_api_version(cls, v: str) -> str:
        import re
        cleaned = v.strip()
        if not re.match(r"^v\d+\.\d+$", cleaned):
            raise ValueError("WHATSAPP_API_VERSION must match format 'vXX.0' (e.g., v21.0, v22.0, v23.0)")
        return cleaned

    @field_validator("WHATSAPP_MODE")
    @classmethod
    def validate_whatsapp_mode(cls, v: str) -> str:
        low = v.strip().lower()
        if low not in ("mock", "live"):
            raise ValueError("WHATSAPP_MODE must be 'mock' or 'live'")
        return low

    @field_validator("TELEGRAM_PARSE_MODE")
    @classmethod
    def validate_telegram_parse_mode(cls, v: str) -> str:
        mapping = {"html": "HTML", "markdown": "Markdown", "markdownv2": "MarkdownV2"}
        key = v.strip().lower()
        if key not in mapping:
            raise ValueError("TELEGRAM_PARSE_MODE must be one of: HTML, MarkdownV2, Markdown")
        return mapping[key]

    @field_validator("TELEGRAM_MAX_RETRIES")
    @classmethod
    def validate_telegram_max_retries(cls, v: int) -> int:
        if v < 1 or v > 10:
            raise ValueError("TELEGRAM_MAX_RETRIES must be between 1 and 10")
        return v

    @field_validator("TELEGRAM_LINK_TOKEN_TTL_DAYS")
    @classmethod
    def validate_telegram_link_token_ttl_days(cls, v: int) -> int:
        if v < 1 or v > 365:
            raise ValueError("TELEGRAM_LINK_TOKEN_TTL_DAYS must be between 1 and 365")
        return v

    @field_validator("NOTIFICATION_TIMEZONE")
    @classmethod
    def validate_notification_timezone(cls, v: str) -> str:
        from zoneinfo import ZoneInfo
        cleaned = (v or "UTC").strip()
        try:
            ZoneInfo(cleaned)
        except Exception as exc:
            raise ValueError(f"Invalid NOTIFICATION_TIMEZONE '{cleaned}': {exc}") from exc
        return cleaned

    @model_validator(mode="after")
    def validate_production_safety(self) -> "Settings":
        env = self.APP_ENV.strip().lower()
        if env == "production":
            if len(self.JWT_SECRET_KEY) < 32 or any(m in self.JWT_SECRET_KEY for m in _INSECURE_SECRET_MARKERS):
                raise ValueError(
                    "PRODUCTION SAFETY ERROR: JWT_SECRET_KEY must be a unique >=32-char secret in production."
                )
            if any(m in self.BOOTSTRAP_ADMIN_PASSWORD for m in _INSECURE_SECRET_MARKERS) or len(self.BOOTSTRAP_ADMIN_PASSWORD) < 12:
                raise ValueError(
                    "PRODUCTION SAFETY ERROR: BOOTSTRAP_ADMIN_PASSWORD must be changed to a strong >=12-char password in production."
                )
            if self.DATABASE_URL.startswith("sqlite"):
                raise ValueError(
                    "PRODUCTION SAFETY ERROR: PostgreSQL DATABASE_URL is required when APP_ENV=production."
                )
            if self.DEBUG:
                raise ValueError("PRODUCTION SAFETY ERROR: DEBUG must be false in production.")
            if "*" in self.cors_origins_list or not self.cors_origins_list:
                raise ValueError(
                    "PRODUCTION SAFETY ERROR: ALLOWED_ORIGINS must specify explicit origins (no wildcard '*') in production."
                )
        if self.WHATSAPP_MODE == "live" and self.WHATSAPP_LIVE_AUTHORIZED:
            missing = [
                k for k in ("WHATSAPP_PHONE_NUMBER_ID", "WHATSAPP_ACCESS_TOKEN", "WHATSAPP_TEMPLATE_NAME")
                if not getattr(self, k)
            ]
            if missing:
                raise ValueError(
                    f"WHATSAPP_MODE=live with WHATSAPP_LIVE_AUTHORIZED=true requires: {', '.join(missing)}"
                )
        return self

    def live_whatsapp_readiness_issues(self) -> List[str]:
        issues: List[str] = []
        if not self.WHATSAPP_LIVE_AUTHORIZED:
            issues.append("WHATSAPP_LIVE_AUTHORIZED is false")
        if not self.WHATSAPP_PHONE_NUMBER_ID:
            issues.append("WHATSAPP_PHONE_NUMBER_ID is missing")
        if not self.WHATSAPP_ACCESS_TOKEN:
            issues.append("WHATSAPP_ACCESS_TOKEN is missing")
        if not self.WHATSAPP_TEMPLATE_NAME:
            issues.append("WHATSAPP_TEMPLATE_NAME is missing")
        if not self.WHATSAPP_TEMPLATE_APPROVED:
            issues.append("WHATSAPP_TEMPLATE_APPROVED is false")
        if not self.WHATSAPP_APP_SECRET:
            issues.append("WHATSAPP_APP_SECRET is missing (required for webhook signature validation)")
        if not self.WHATSAPP_WEBHOOK_VERIFY_TOKEN:
            issues.append("WHATSAPP_WEBHOOK_VERIFY_TOKEN is missing (required for webhook verification)")
        return issues

    def validate_live_whatsapp_startup(self) -> None:
        """Fail fast at startup when WHATSAPP_MODE=live is incomplete (never fall back to mock)."""
        if self.WHATSAPP_MODE != "live":
            return
        if not self.WHATSAPP_LIVE_AUTHORIZED:
            raise RuntimeError(
                "WHATSAPP LIVE STARTUP ERROR: WHATSAPP_MODE=live requires WHATSAPP_LIVE_AUTHORIZED=true. "
                "Refusing to silently fall back to mock mode."
            )
        missing = [
            k
            for k in ("WHATSAPP_PHONE_NUMBER_ID", "WHATSAPP_ACCESS_TOKEN", "WHATSAPP_TEMPLATE_NAME")
            if not getattr(self, k)
        ]
        if missing:
            raise RuntimeError(
                f"WHATSAPP LIVE STARTUP ERROR: Missing mandatory Meta Cloud API credentials: {', '.join(missing)}. "
                "Refusing to silently fall back to mock mode."
            )
        if not self.WHATSAPP_TEMPLATE_APPROVED:
            raise RuntimeError(
                "WHATSAPP LIVE STARTUP ERROR: WHATSAPP_TEMPLATE_APPROVED is false. "
                "Approve cve_security_alert in Meta WhatsApp Manager and set WHATSAPP_TEMPLATE_APPROVED=true."
            )

    def telegram_readiness_issues(self) -> List[str]:
        import re
        issues: List[str] = []
        if not self.TELEGRAM_ENABLED:
            issues.append("TELEGRAM_ENABLED is false")
        token = (self.TELEGRAM_BOT_TOKEN or "").strip()
        if not token:
            issues.append("TELEGRAM_BOT_TOKEN is missing")
        elif not re.match(r"^[0-9]{5,16}:[A-Za-z0-9_-]{20,}$", token):
            issues.append("TELEGRAM_BOT_TOKEN format appears invalid")
        return issues

    def validate_telegram_startup(self) -> None:
        """Fail clearly at startup when TELEGRAM_ENABLED=true lacks a valid bot token."""
        if not self.TELEGRAM_ENABLED:
            return
        token = (self.TELEGRAM_BOT_TOKEN or "").strip()
        if not token:
            raise RuntimeError(
                "TELEGRAM STARTUP ERROR: TELEGRAM_ENABLED=true requires TELEGRAM_BOT_TOKEN to be configured."
            )
        import re
        if not re.match(r"^[0-9]{5,16}:[A-Za-z0-9_-]{20,}$", token):
            raise RuntimeError(
                "TELEGRAM STARTUP ERROR: TELEGRAM_BOT_TOKEN does not match the official Telegram Bot API token format."
            )

    def browser_push_readiness_issues(self) -> List[str]:
        issues: List[str] = []
        if not self.BROWSER_PUSH_ENABLED:
            issues.append("BROWSER_PUSH_ENABLED is false")
        if not (self.VAPID_PUBLIC_KEY or "").strip():
            issues.append("VAPID_PUBLIC_KEY is missing")
        if not (self.VAPID_PRIVATE_KEY or "").strip():
            issues.append("VAPID_PRIVATE_KEY is missing")
        if not (self.VAPID_CLAIMS_SUBJECT or "").strip():
            issues.append("VAPID_CLAIMS_SUBJECT is missing")
        return issues

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
