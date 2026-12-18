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
| Current candidate CI and push (at Round22 report time) | OPEN | This row records the pre-commit state; see Round23 post-push result below. |
| Overall Goal | **NO_GO / OPEN** | D2-14 handoff, D2-07, D2-13, full visual acceptance, CI/push and external coverage remain open. |

## Round23 delivery reconciliation (2026-12-09)

The Round22 candidate was committed and pushed to the authorized development branch. Product code is commit `f6194f21c150570fd2022329ed50fed4d3b277f9`; code/probe HEAD is `7aae962528215f4246ede0535489d7420345467a`; report branch HEAD is `9436f83cfe4b34e47edfcb2c5f913e3ff5415152`. All seven workflows succeeded on both the code/probe HEAD and report HEAD: Privacy Guard, Go parity stage gate, Go preview qualification, Go CLI catalog, Go real-root change acceptance, Go production parity release qualification, and Test Install. The product candidate binary remains SHA-256 `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665`. This delivery result does not close D2-14, D2-07, D2-13, or the final-candidate 18-screen matrix; overall Goal remains **NO_GO / OPEN**. Details and preserved failed runs are in [Round23 delivery report](report-round23-delivery-20261209.md).
