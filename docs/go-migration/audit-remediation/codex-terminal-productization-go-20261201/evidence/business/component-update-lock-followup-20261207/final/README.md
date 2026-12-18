# Component update lock regression follow-up · 2026-12-07

## Why this follow-up exists

Commit `0854b88f02807d27d44ffadb7c76b8977f048e99` was pushed and its GitHub Actions were read against that exact SHA. Seven workflow records succeeded (including the duplicate push/PR Privacy Guard runs), but Go production parity release qualification failed F13: a rejected manifest changed the sandbox tree because `Apply` created the shared lock before validating/downloading the candidate. The failed workflow remains available at [run 47748282251](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47748282251).

The first code correction moved lock acquisition after read-only manifest and artifact preflight, then re-read the installed version under the lock before any backup or write. That preserved serialization but initially left the JSON `action` field unset on digest failure; the F13 version-table fixture exposed it. The final correction fills the preflight report and repeats the decision under lock. Both failures are retained in the workflow/attempt records; neither assertion was removed or weakened.

## Final rerun

- Full F13 feature fixture: **58 PASS / 0 FAIL** in a disposable `idleleo-e2e:24.04` Docker container with Nginx installed inside that container. It covers real sandbox Xray/Nginx artifacts, downgrade and digest refusal with unchanged trees, failed-health rollback, and Bash version comparison.
- Pinned Go 1.27.4: `go test -race` and `go vet` passed for `componentupdate`, `host`, `schedule`, and `cli`.
- Real Docker/systemd/Xray/Reality Phase E/F: **24 PASS / 0 FAIL**. GeoData refresh and bad-checksum refusal passed. Xray replacement, backup, locked-writer refusal, bad-digest and downgrade checks passed. The service stayed active and the real client returned HTTP 301 / 167 bytes after baseline, refresh, component reinstall, and lock refusal.
- Candidate `idleleo` SHA-256: `5bca0bb2b9f1f966f74847d10dc90f7bd359fe19511f3256d8f7398b60b1cc53`.

`attempts/f13-before-report-preflight-fix.commands.log` records the intermediate F13 failure (57/1) that found the JSON report regression. The successful full transcript is in `F13-fixed/commands.log`; Phase E/F raw logs, PTY streams, screen reconstructions, runner scripts, and summary are in `phase-ef/`; `phase-ef/run_phase_ef.sh` is the parameterized replay entry. The share payload was redacted; the generated fixture credential is not needed to reproduce the result.

These checks close the shared-lock regression and F13 fallout only. They do not close the Bash-to-Go ownership handoff, D2-07, D2-08, D2-13, D2-14, or the overall Goal.
