# Round22 acceptance ledger · 2026-12-09

| Contract area | Result | Evidence / remaining limit |
|---|---|---|
| Candidate build | PASS | Go 1.27.4, Linux/amd64, candidate SHA-256 `ff6db2da…`; not committed or pushed. |
| Go package regression | PASS | `go test ./internal/acme ./internal/schedule ./internal/cli -count=1` on Ubuntu `.223`. |
| ACME renewal success | PASS (isolated CA) | Real Pebble HTTP-01, certificate fingerprint/serial/issuer changed, TLS verify code 0, Xray client HTTP 301 / 167 bytes. Not a public CA test. |
| Not-due behavior | PASS | Fingerprint and Xray start time unchanged. |
| ACME unreachable behavior | PASS | Old fingerprint and serial preserved; durable failure alert present; Xray remained active. |
| Partial service reload rollback | PASS | Pebble issued a replacement; Xray restarted to the new pair, injected first Nginx reload exit 42, then both services reloaded the restored old pair. Old cert/key hashes remained identical; Nginx served fingerprint matched restored disk cert; Xray active and client HTTP 301 / 167 bytes. |
| Go-owned cert cleanup | PASS | Two unused Go-owned cert/key files removed; active pair stayed byte-identical; Xray client remained functional. |
| Bash renewal writer handoff | PARTIAL | Bridge keeps Bash `ssl_update.sh` cron and does not migrate effective Bash host/production CA policy into Go. No cron removal or exclusive-writer claim. |
| CJK/default font requirement | PASS (targeted) | Product has no font selection or font package dependency. Evidence renderer used Ubuntu system default monospace; no font package installed during this run. Independent QA found the Chinese/language fallback frames readable. |
| Full 18-screen QA / owner signoff | OPEN | Round21 QA reviewed five targeted frames, not all 18 on final candidate. |
| D2-07 scheduled Xray/Nginx update | BLOCKED / OPEN | Signed component update, cadence/retry and rollbackable cron handoff not implemented. |
| D2-13 forward update | PARTIAL | No newer Xray release existed in the audited upstream state; NGINX forward apply with production trust not proven. |
| Current candidate CI and push | OPEN | Candidate code uncommitted; no CI workflow result. |
| Overall Goal | **NO_GO / OPEN** | D2-14 handoff, D2-07, D2-13, full visual acceptance, CI/push and external coverage remain open. |
