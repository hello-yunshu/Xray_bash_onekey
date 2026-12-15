# Bash-owned TLS root: Go-owned orphan cleanup and handoff assessment · Round21

## Result

The isolated same-root cleanup assertion **passed**. A frozen Bash 3.3.6 TLS/Xray/Nginx fixture was created in a disposable Ubuntu systemd Docker root. The current Go candidate from commit `16e7dc39` completed Bridge `PREPARED → COMMITTED` in that same root. It retained Bash `auto_update.sh` and `ssl_update.sh` cron lines.

After activation, the Go CLI issued a second, unused test certificate under `/etc/idleleo/cert/round21-orphan` against local Pebble. The issuance code itself created the content-bound `.managed-by-idleleo` marker; the runner did not hand-write or alter it. Pebble logged an actual HTTP-01 validation attempt and valid authorization. The ordinary Go menu then previewed exactly this unused Go-owned directory (`remove 1; keep 4`). Immediately before confirmation, the PTY driver rechecked marker-to-file SHA-256 bindings, absence of Xray/Nginx references, active services and successful direct TLS/Xray-client probes, and created a container-local backup. It then sent the displayed `1` Continue choice. The menu reported one item removed; post-delete checks found the orphan absent and absent from a new cleanup preview.

Before and after deletion, the Bash-owned active certificate pair was byte-identical; Xray and Nginx remained active; TLS returned HTTP 200 with `sslVerify=0`; the legal VLESS-over-WebSocket client returned HTTP 200 / 46 bytes; the root crontab hash was unchanged. The target and Pebble containers plus the dedicated network were removed by the runner. Other existing containers were not targeted.

## Bridge/audit limitation

The initial bridge audit verdict was `needs-fix`: it requested the expected root-key mode change `0640 → 0600`. Bridge activation applied that mode and the runtime after-state shows `0600`, but this package does **not** claim the initial audit verdict was clean. The bridge also ran with `candidatePinned=false` because no trusted release manifest was supplied. The product candidate itself was the recorded `16e7dc39` artifact; the matching recovery binary was freshly built from the same commit using the pinned Go image.

## Renewal-writer assessment: still unsafe / not run

The read-only state shows `schedule.status` timer active and a `cert-renew` job name in the schedule, but `xray cert status` reports `jobEnabled=false`. Bridge status and retained cron lines show the Bash `ssl_update.sh` writer still present. The current fixture does not establish a safe, exclusive Go renewal configuration/ownership handoff, and removing the Bash cron or enabling a competing Go renewal writer would cross the authorization boundary. Therefore no renewal command, `schedule install`, Bash cron edit/removal, ownership-guard bypass, or active-certificate rotation was attempted. No public CA or external DNS domain was contacted; the CA is local Pebble.

## Evidence map

- `pty/go-cert-cleanup-delete.pty.log`: true PTY preview, default-No prompt, explicit `1`, removal result.
- `logs/go-cert-issue.json`, `logs/manager-created-ownership-marker.txt`, `logs/orphan-before.sha256`: issue result and manager-created identity-bound marker.
- `logs/orphan-cleanup-preview.json`, `logs/pre-confirm-checks.json`, `logs/orphan-cleanup-after.json`: deletion plan, second-check data, and post-delete plan.
- `logs/bridge-*.json`, `logs/schedule-status-before-delete.json`, `logs/cert-status-round21.json`: migration and writer state.
- `logs/services-*`, `logs/https-*.txt`, `logs/xray-client-*.txt`, `logs/*test*`, and `logs/*sha256`: service, TLS/client, config and before/after hash assertions.
- `logs/pebble.log`: actual local HTTP-01 validation trace. Account/order/challenge identifiers were redacted in this copy.
- `attempts/a01-recovery-staging-path.md`: preserved preflight path typo; no test was run in that attempt.
- `replay/`: host, in-container and PTY runner sources.

This package does not change the formal report, ledger, source code, or acceptance threshold. D2-14 remains **PARTIAL** because renewal writer handoff, public-CA renewal, and failure-preservation handoff remain untested.

## Integrity

From this directory:

```bash
sha256sum -c SHA256SUMS
python3 verify_index.py
```
