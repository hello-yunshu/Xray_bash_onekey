# Attempts r01–r05

- **r01 (`r01-bin-unset`)** — runner exited before Bridge invocation because the in-container script had no `BIN` value. Preserve logs as a failed setup attempt; no migration assertion from it.
- **r02 (`r02-pty-args`)** — capture helper received `--out` although its interface expects an output path positionally. Bash status and Bridge lifecycle were captured; overall runner failed before complete PTY sequence.
- **r03 (`r03-pty-exit`)** — Bridge reached `COMMITTED` and Go certificate status rendered, but capture timed out because the PTY input sequence did not send the final zero/back input.
- **r04 (`r04-footer-spacing`)** — same status page captured; marker expected `0 Back`, while terminal rendered `0  Back`, so the assertion failed. A follow-up script change was saved as `r04-nextpty/run_inside.sh`.
- **r05 (top-level evidence)** — corrected PTY marker/input sequence; complete run exited 0. This run is the only complete same-root attempt. Earlier failures are retained unchanged apart from path redaction.
