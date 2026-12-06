# Bash / Go clean-sequence comparison · 2026-12-07

## Scope

Real comparisons ran on Ubuntu `.223` in a disposable `idleleo-e2e:24.04` Docker container with systemd and Xray 26.11.9. Bash v3.3.6 was installed first; the Go candidate was then prepared, validated and activated in the same intended order, with no cross-manager writes after prepare. No host service or production VPS was touched. Candidate/build identifiers and task facts are in [task-comparison-clean-summary.json](logs/task-comparison-clean-summary.json); artifact digests are in [SHA256SUMS](SHA256SUMS) and [evidence-index.json](evidence-index.json).

This remains a partial D2 comparison. PASS means the exact listed operation ran and its runtime evidence was observed; it does not close other task families.

## Results

| Task | Bash v3.3.6 | Go d036074b | Result |
|---|---|---|---|
| Install / migration | Frozen Bash installer installed Xray; one VLESS user, service active, config test exit 0 | Go migration reached PREPARED → VALIDATED → COMMITTED; active entry switched to Go, service stayed active | Both sides have clean-sequence execution evidence |
| Add / remove user | Actual menu add 1→2 and remove 2→1; Xray active/config test 0 | Actual menu add 1→2 and remove 2→1; both COMMITTED; actual Reality client returned HTTP 301 / 167 bytes after add | Both sides exercised; Go removal hash is recorded without claiming byte identity with pre-add config |
| Port | Actual Bash menu moved 443→8443→443; config tests 0, active service; backup restore also returned 8443→443 | Original Go candidate disabled the task because imported Bash metadata has no `install.port`. A temporary UI-only inference experiment exposed the route, but the Go core safely refused the write because `install_config.json` is still Bash-owned. No write occurred; port stayed 443 and Xray remained active/config-valid. The experiment was reverted. | Bash menu/config PASS only; Bash data-plane not recorded; Go BLOCKED by ownership guard, not a pass |
| Service / logs | Menu entry was captured, but this run did not reach the Bash service status/log action | Go menu reported Xray active/enabled, Nginx absent/inactive and scheduler timer active/enabled; error-log view contained service-start events | Go read-only PASS; Bash comparison OPEN |
| Update | No safe Bash read-only update check was established in this run | Actual Go check reported no update channel configured; no update was applied | OPEN; no update-apply test was attempted |
| Backup / restore | Bash menu created a backup, but the restore menu reported failure because `cp` could not replace the active Xray binary (`Text file busy`). The config had already returned to port 443 and Xray remained active/config-valid, so this is only a partial restore; no post-restore Bash client probe was run | Go menu created a 6-file archive, verified it, then restored it after a test user add; six files restored, a pre-restore backup was created, client count returned to 1, Xray active/config test 0. A real Xray Reality client probe after restore returned HTTP 301 / 167 bytes; the UTC timestamp, redacted command and raw curl stdout are in `go/go-after-restore-client-probe.log`. | Go restore includes a post-restore client data-plane probe; Bash restore remains operation/config-only without a client re-probe |
| Certificate | Reality/raw fixture has no TLS certificate | Same | Not applicable to this fixture; overall certificate comparison remains OPEN |

## Port ownership finding

After activation, `/etc/idleleo/conf/install_config.json` still exists as legacy Bash-owned metadata. The Go menu originally disables the port task because `metadata.Install` is absent. The temporary commit `acea72ab9` derived the sole VLESS listener port from the already inspected runtime and displayed the task; a real menu attempt then failed closed with `this root is managed by the Bash installer ... refusing to edit only the Go copy`. The port remained 443, Xray was active, and `xray run -test` returned 0. That UI-only commit was reverted by `28b7316a6`; the production candidate source remains `d036074b`.

This is a real product boundary, not a menu pass. The failure page then suggests choosing another port, but the root cause is ownership and cannot be cleared by changing the port; record that as an inaccurate next-step message. Do not remove the ownership guard or sync legacy metadata without a reviewed migration/cron handoff transaction. The old Bash auto-update cron is explicitly retained for unsupported legacy jobs, which makes a blind Go-only port write unsafe.

## Evidence and privacy

- `bash-install/pty/` and `go/pty/` hold actual PTY screen transcripts; they are not design mockups.
- State JSON records counts, ports, service state, hashes and Xray config-test results. Go client probe records HTTP 301 / 167 bytes; the temporary client config and share URI were deleted in the container.
- Raw Bash install/expect logs, identity data, raw config and backup archives are excluded. Included captures redact emails, UUIDs, share URIs, public keys, short IDs and spiderX fields.
- The earlier mixed-order migration drift failure remains in the parent directory as its own failure evidence; this clean-sequence run does not erase or reinterpret it.

## Remaining D2 work

1. Reconcile Bash-owned install metadata and retained cron with a safe migration handoff, then rerun Go port change and data-plane checks; do not weaken the current write guard.
2. Complete the Bash service/log and update comparison in an isolated pre-migration container if it can be done without applying an uncontrolled update.
3. Use a TLS/Nginx fixture for a same-task certificate status/renew/clear comparison.
4. Bind the candidate to a trusted update manifest/channel before claiming update qualification.
