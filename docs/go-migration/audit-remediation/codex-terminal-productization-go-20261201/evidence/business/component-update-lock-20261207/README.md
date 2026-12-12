# Go component update shared-lock hardening · 2026-12-07

## Result

The Go component updater now acquires the shared project update lock before it reads a manifest and holds it through activation, health checks, and service restart. This serializes manual Xray/Nginx replacement with other Go transactions that use the same lock. It does **not** close the Bash ownership handoff or make the unsigned component manifest suitable for unattended updates; D2-07 remains blocked and the migration Guard remains fail-closed.

The live rerun passed **24/0** in a disposable Ubuntu systemd Docker node. It installed the Go-managed node, drove the component menu through a real Xray same-version replacement, and then held `/run/lock/idleleo-update.lock` from a competing process while repeating the menu action. The menu reported `another change transaction holds the lock`; the Xray binary SHA-256 and backup count did not change, Xray remained active, and the real Reality client still returned HTTP 301 / 167 bytes. Bad-digest and downgrade paths also retained the installed artifact. GeoData refresh and its bad-checksum refusal passed in the same regression.

## Build and source provenance

- Base source commit: `a38b96def7c0998213d5f1482de857e85346899f`.
- Patch SHA-256: `70301337aa6e58c01f02cc08ffb85193022275f92b51d03ed55f46ac35434a60`.
- Go build image: `golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`.
- Build flags: `GOTOOLCHAIN=local CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false ./cmd/idleleo`.
- Candidate `idleleo` SHA-256: `c0db08ffa61d2bb9a9ba63dcce0845d08bc430a0ea41d351e1a61e3ac16c5f5f`.
- Test node image: `idleleo-e2e:24.04`, image ID `sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a`.
- Xray `26.11.9` SHA-256: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`.

The targeted Go regression ran with `-race` for `internal/componentupdate`, `internal/host`, `internal/schedule`, and `internal/cli`; all passed. `go vet` passed on the same package set. The exact output is in [`verification.log`](verification.log).

## Real runtime evidence

- The authoritative rerun is [`rerun/logs/inside.log`](rerun/logs/inside.log), with the actual PTY streams in [`rerun/pty/`](rerun/pty/).
- The lock contention menu frame is [`component-update-locked.screen.log`](rerun/pty/component-update-locked.screen.log). It is an ANSI screen reconstruction from the real PTY, not a design reference.
- `rerun/summary.json` records the candidate hash and **24 PASS / 0 FAIL**.
- The first run is intentionally retained at the package root. Its only failure was an overly narrow test assertion expecting a different English lock message; the PTY already showed the correct lock refusal, and binary hash, backup count, service state, and client data plane all remained correct. The corrected assertion passed in the fresh rerun. The failed assertion was a harness defect, not silently removed product evidence.
- The disposable Docker node was removed after capture. No production VPS or host service was touched.

## Remaining D2-07 work

The update lock closes a real concurrent Go writer gap, but it does not supply the missing complete handoff. `internal/componentupdate` still has no signed Xray/Nginx release channel, and `schedule.auto-update` updates only the Go manager binary; the Bash Xray/Nginx update cron remains retained. Do not remove those Bash writers or relax the ownership Guard until a signed, serialized Go executor and same-root migration/rollback path are implemented and validated.
