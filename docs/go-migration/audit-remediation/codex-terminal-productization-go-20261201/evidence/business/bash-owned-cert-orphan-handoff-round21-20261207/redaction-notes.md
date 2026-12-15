# Redaction notes

- Replaced operator/root home-specific acme.sh path with `<redacted-home>/.acme.sh` and remote home paths with `<redacted-home>` in copied output.
- Redacted temporary Pebble account URLs, one-time HTTP-01 challenge token, authorization/challenge identifiers, and order identifiers. The local CA log still shows the challenge host/port, validation attempts, and valid authorization result.
- No certificate key, ACME account private key, or backup archive was copied into evidence. Certificate/key SHA-256 fields remain for ownership proof.
- Replay Python source contains regex code for matching redaction targets; this is not captured user data.

- Replaced the two browser user-agent version literals that looked like routable IPv4 values with `<version-redacted>`; request path, status, and byte count are unchanged.
