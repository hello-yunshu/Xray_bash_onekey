# Round19: held-lock update plumbing prework

## Scope and result

This is a bounded Go concurrency-plumbing change, not a scheduler or Bash-cron handoff. `UpdateLock.Holds` verifies that a live lock belongs to the normalized lock path and that the lock file has not been replaced. `componentupdate.ApplyWithLock` reuses that held lock for the existing component-update transaction and leaves lock release to its caller. The existing `Apply` entry point still acquires and releases its own lock. No CLI flag exposes the new API, and the scheduler does not call it.

The change preserves the current fail-closed Bash ownership Guard. It does not change cron files, update cadence, retry policy, component channel, or ownership metadata. D2-07 remains open.

## Targeted verification

On Ubuntu `.223`, using the locally available pinned image `golang:1.27.4` (`sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`), the four changed Go files were formatted. With `GOTOOLCHAIN=local`, `GOPROXY=off`, and `GOFLAGS=-mod=vendor`, these commands completed successfully:

```text
go test ./internal/host ./internal/componentupdate
go test -race ./internal/host ./internal/componentupdate
go vet ./internal/host ./internal/componentupdate
```

The successful test output is preserved in `logs/go-targeted.log`; `go vet` exited zero with no diagnostics in the same command chain. Added coverage checks exact live lock ownership, path replacement, release state, reuse without releasing the caller lock, and rejection of nil/wrong-root locks before writes.

Two binaries were built from the same source tree at base commit `c2df37284089f1d570a6556afa67073cab39eb49` plus the four uncommitted files represented in this change. The `idleleo` binary reports `idleleo 0.2.0-phase04（Go）`; the recovery binary's help command ran successfully. Their observed SHA-256 values are recorded in `logs/build-and-version.txt`. These are build/smoke evidence, not a full candidate qualification.

## Full-suite limitation

`go test ./...` was attempted in the pinned Docker Go environment but did not complete: the `.223` host filesystem was at 100% (`/dev/sda1`, 502 MiB free at the check), and Docker compilation/vet temporary files failed with `no space left on device`. The doctor package also correctly reported only 7 MiB available inside its constrained test container. This is an environment-capacity failure, not a passing test and not evidence of a source assertion failure. The complete raw command output was not persisted by the runner; `logs/full-go-r01-no-space-summary.txt` is explicitly a contemporaneous summary, not raw output. No shared host or Docker data was removed to make room. The pushed commit's CI is required for full workflow validation.

An initial `bash -lc` attempt also failed because the login shell reset PATH and could not locate Go; it is preserved in `logs/go-targeted-r01-login-shell.log`. The succeeding run used a non-login shell.

## Reproduction and integrity

The sparse checkout on `.223` was at the exact base commit above with only these four source/test files modified. It used vendored dependencies and did not access the network for Go modules. The full-suite failure must remain visible in any acceptance summary.

Run `sha256sum -c SHA256SUMS` to verify package files. The package index is generated after the final README/logs are written.

Captured PTY/package logs preserve their original ANSI and carriage-return bytes. A whole-tree `git diff --check` therefore reports trailing whitespace in those raw captures; they are intentionally not normalized. The final whitespace check is scoped to authored source and documentation.
