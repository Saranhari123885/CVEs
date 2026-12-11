"""Structured logging setup with sensitive-value redaction."""

import logging
import re
import sys


REDACT_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(apiKey=)[^&\s]+", re.IGNORECASE),
    re.compile(r"((?:password|temporary_password|vapid_private_key|setup_token|reset_token|refresh_token)[\"':=\s]+)[^\s,\"'}]+", re.IGNORECASE),
    re.compile(r"(https?://api\.telegram\.org/bot)[0-9]+:[A-Za-z0-9_-]+", re.IGNORECASE),
    re.compile(r"(\bbot)[0-9]+:[A-Za-z0-9_-]{20,}", re.IGNORECASE),
    re.compile(r"()\b[0-9]{5,16}:[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)", re.IGNORECASE),
]


class RedactingFilter(logging.Filter):
    """Prevents tokens, passwords, or API keys from leaking into logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for pat in REDACT_PATTERNS:
            msg = pat.sub(r"\1[REDACTED]", msg)
        record.msg = msg
        record.args = ()
        return True


def configure_logging(level: str = "INFO") -> None:
    log_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
    )
    handler.addFilter(RedactingFilter())

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(log_level)
    root.addHandler(handler)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("apscheduler").setLevel(logging.INFO)

