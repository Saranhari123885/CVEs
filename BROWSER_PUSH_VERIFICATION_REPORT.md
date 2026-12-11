# BROWSER PUSH VERIFICATION REPORT — TechStack CVE Watch

## 1. Summary
- **VAPID Configuration**: Verified P-256 uncompressed public key (`87` Base64URL chars, `65` bytes starting with `0x04`), keypair cryptographic match (`keys_match: True`), `py_vapid.Vapid02` JWT signing, and `aes128gcm` encryption (`120` bytes) without exposing `VAPID_PRIVATE_KEY`.
- **Security Hardening Applied**:
  - Added SSRF prevention (`validate_push_endpoint_url`) rejecting non-HTTPS URLs, localhost, `.local`/`.internal`, RFC1918, loopback, and metadata IPs at `/push/subscribe` and before delivery.
  - Redacted push capability endpoint URLs in `sanitize_push_error()`.
  - Fixed `scope=mine` counts leak and custom-role `notifications.manage` alignment for `scope=all`.
  - Added `retry_pending_push_deliveries` and startup recovery for `PROCESSING` push rows in `realtime_notifications.py`.
  - Enforced same-origin URL sanitization in `frontend/public/sw.js` `notificationclick`.
- **Automated Verification (`pytest`)**: **PASS** (`test_browser_push_diagnostics_and_flow.py`, `test_ssrf_push_redaction_and_scoped_counts_regressions`, `test_realtime_push_and_platform.py`).
- **Live Chrome Desktop Verification**: **BLOCKED** — Chrome DevTools MCP could not attach (`DevToolsActivePort` missing), and `cvewatch.db` currently contains `0` `browser_push_subscriptions`. Manual live browser testing on `http://localhost:5173` (verifying `fcm.googleapis.com:443` / `mtalk.google.com:5228` reachability in regular non-Incognito Chrome) is required to confirm OS toast display.
