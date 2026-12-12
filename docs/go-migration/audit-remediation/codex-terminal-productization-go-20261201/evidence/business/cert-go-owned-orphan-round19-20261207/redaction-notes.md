# Redaction notes

- Replaced `/root/.acme.sh` with `<redacted-home>/.acme.sh` in copied reports/logs.
- Redacted Pebble account URL identifiers and one-time HTTP-01 challenge token/identifier in the copied Pebble log. The retained log still records the validation URL host/port, attempts, and valid authorization result.
- No raw certificate private key, ACME account private key, full cert/key backup, or user share URI is included. Certificate/key SHA-256 values remain to prove ownership and before/after identity.
- `replay/*.py` contains regular expressions used to detect/redact UUID/URI values; these are code patterns, not captured identifiers.
