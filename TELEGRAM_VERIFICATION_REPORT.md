# TELEGRAM VERIFICATION REPORT — TechStack CVE Watch

## 1. Configuration & Live Bot Check
- `TELEGRAM_ENABLED=true`, `TELEGRAM_BOT_TOKEN` configured (`len=46`, redacted in logs and hidden from UI), `TELEGRAM_LINK_TOKEN_TTL_DAYS=90`.
- **Read-Only Live Bot API Check (`TelegramBotClient().get_me()`)**: `ok=True`, Bot Username `@CVE_tech_bot`, error `None`.
- **Live Message Send Test**: Deliberately NOT dispatched unprompted (`1` `telegram_recipients` row preserved untouched).

## 2. Security & Delivery Audit Results
- **90-Day Single-Use Linking Tokens**: Cryptographically random (`LINK_...`), stored as SHA-256 hashes, account-bound, rate-limited, revocable, and claimed atomically via conditional `UPDATE ... WHERE used_at IS NULL AND revoked_at IS NULL` in `telegram.py` (stopping TOCTOU reuse races).
- **Status Separation**: API acceptance is recorded strictly as `ACCEPTED` (`provider_message_id` stored) and never misrepresented as user receipt or read.
- **Retry & Formatting Fixes Applied**:
  - `retry_pending_telegram_deliveries` now filters `is_test == False`, applies exponential backoff (`60 * 2^(attempts-1)` capped at `3600s`), and transitions deliveries exhausting `max_total_attempts` cleanly to `FAILED`.
  - Fixed `Markdown` vs `HTML` parse-mode mismatch and prevented emergency fallback truncation from cutting HTML tags.
  - Scoped `/api/v1/telegram/status` global `last_test` and `recipient_counts` to `notifications.manage` / `telegram.manage_recipients` holders.
- **Automated Verification (`pytest`)**: All 20 `test_telegram_notifications.py` tests + 7 `test_alert_format_and_90day_linking.py` tests + `test_matching_version_eval_and_outbox_recovery_regressions`: **PASS**.
