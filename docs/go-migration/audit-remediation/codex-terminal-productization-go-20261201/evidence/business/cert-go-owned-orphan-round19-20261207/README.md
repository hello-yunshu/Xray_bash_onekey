# Round19: Go-issued owned orphan certificate cleanup

## Result

**PASS for this isolated cleanup assertion; no claim about public-CA issuance or renewal handoff.** On Ubuntu `.223`, a disposable systemd Docker container ran the current authorized product tree. The Go CLI issued an ACME certificate through its supported `xray cert issue` command against a local Pebble CA with HTTP-01 validation. The Go issuance code created the ownership marker and bound both certificate and key by path, type, and SHA-256. No marker was written or edited by the runner.

The newly issued pair lived under `/etc/idleleo/cert/round19-orphan/`, was not referenced from Xray, Nginx, or schedule configuration, and was not used by either service. The cleanup preview returned exactly that directory as `owner=project`, `inUse=false`, `action=delete`. The ordinary Go menu displayed the exact path and `remove 1 item(s); keep 4`, then a default-No confirmation. The PTY driver explicitly sent `1` (Continue) only after rechecking marker-bound hashes, config references, active services, direct HTTPS and Xray client probes, and making a temporary backup inside the disposable container. The menu reported `removed 1 item(s), kept 4`; afterward the orphan directory was absent and the remaining cleanup preview no longer included it.

## Runtime and safety

- Only a new Docker network and one-time containers were used. The target root was disposable; the host removed both containers and the network at runner exit.
- Pebble's log records an HTTP-01 attempt to `acme.local:5002`, followed by a valid authorization. `PEBBLE_VA_ALWAYS_VALID` was not set. This was an actual Go ACME protocol/client run and challenge validation, but the CA was local Pebble and the reserved test domain had no public DNS. It is not public Let's Encrypt issuance.
- Xray and Nginx were active before and after deletion. Direct TLS returned HTTP 200 with verified temporary test CA (`sslVerify=0`). The Xray VLESS/WebSocket client returned HTTP 200 and 46 bytes both before and after. The active certificate pair remained unchanged.
- The seeded cron hash was identical before and after; no certificate-renew Bash cron was removed or edited, and no renewal handoff was tested.
- Cleanup was executed only through the normal Go menu, not direct `xray cert clear --yes`. The raw key and temporary backup were not copied into evidence; both remained inside the disposable container, which was removed.

## Evidence map

- `pty/go-cert-cleanup-delete.pty.log`: real ANSI PTY path, preview, explicit confirmation, and result.
- `logs/go-cert-issue.json`, `logs/manager-created-ownership-marker.txt`, `logs/orphan-before.sha256`: issuance and path/hash-bound ownership proof.
- `logs/orphan-cleanup-preview.json`, `logs/pre-confirm-checks.json`, `logs/delete-assertion.txt`, `logs/orphan-cleanup-after.json`: plan, second checks, deletion result, post-delete plan.
- `logs/pebble.log`: local CA HTTP-01 validation record; sensitive transient challenge/account tokens were redacted in the local copy.
- `logs/https-*.txt`, `logs/xray-client-*.txt`, service/config logs, and cron hashes: pre/post service and data-plane evidence.
- `attempts/r01-run-path-failure/`: retained initial runner failure. It failed because the inside script was not copied to the mounted evidence path; no product command ran in that attempt. The corrected R02 complete run exited 0.
- `replay/`: runner and PTY driver source.

The evidence verifier scans captured logs for private-key blocks, share URIs, UUID values, challenge tokens and operator paths. An independent repository privacy scan initially flagged the Chrome user-agent version because it resembled a public IPv4 literal, plus the verifier regex text itself. Only that UA version token is redacted; request paths, status codes, byte counts and loopback client fields are unchanged. The verifier now constructs home-path patterns from separate byte fragments. The Pebble challenge token and account URL IDs were redacted. No source or acceptance ledger/report was edited.

## Integrity verification

From this directory:

```bash
sha256sum -c SHA256SUMS
python3 verify_index.py
```
