# P1-A: SIGINT / Ctrl-C during the service-apply stage of a real transaction

Command surface: `change set-inbound-port` and `xray user add` on the real root with
`--service /usr/local/bin/xray-apply-slow` (a wrapper that sleeps 6 s and then
runs `systemctl restart xray`). The signal is delivered 2 s after start, i.e.
**after the config rename/commit and while the service applier is running**, so
the transaction must either converge to ROLLED_BACK or prove a committed state.

Harness: `sig_case.sh` (archived here). `int` = `kill -INT <pid>`; `pty` = a real
`o.forkpty()` child with `TIOCSWINSZ 24×80` and a literal `\x03` written through
the line discipline, which sends SIGINT to the foreground process group.

| # | lang | action | signal | rc | journal | config read-back | listener |
|---|---|---|---|---|---|---|---|
| 1 | zh | set-inbound-port 8443 | SIGINT | 9 | `ROLLED_BACK`, `serviceExit=-1` | SHA `519c166d…` = before, inbound port 10000 | `:443` unchanged |
| 2 | en | set-inbound-port 8443 | SIGINT | 9 | `ROLLED_BACK`, `serviceExit=-1` | SHA `519c166d…` = before | `:443` unchanged |
| 3 | zh | user add | SIGINT | 9 | `ROLLED_BACK`, `serviceExit=-1` | SHA `519c166d…`, users 1 → 1 | `:443` unchanged |
| 4 | en | user add | Ctrl-C in PTY | sh exit −2 (SIGINT), transaction output `ROLLED_BACK` | `ROLLED_BACK`, `serviceExit=-1` | SHA `519c166d…`, users 1 → 1 | `:443` unchanged |

Every case also re-ran `/usr/local/bin/xray -test -config` on the restored file:
`Configuration OK.`; `systemctl is-active xray nginx` = `active active`.

Observed shapes (not defects):

- A SIGINT at this stage is converged by the app into a service-apply failure and a
  rollback (rc **9**), not an abrupt 130. The stderr is the localized
  `服务应用失败（退出码 -1），已回滚：` / `service apply failed (exit -1), rolled back: `.
- The journal keeps the candidate `newSha256` next to the restored `oldSha256`, so
  the rolled-back state is auditable without trusting stdout.
- The first PTY attempt in `signal-matrix-raw.log` is **invalid as a signal case**:
  the harness sent `\x03` only after the child produced output, so the transaction
  had already COMMITTED. It is kept verbatim, and the same harness line was fixed
  with an independent timer before case 4 above. The COMMITTED run did prove that
  an un-signalled slow-service transaction converges and that
  `xray user remove` restores the exact previous SHA (`519c166d…`).

A separate `--fault` injection is not used here; the signal is delivered by the
test harness to the real CLI process, and the service applier is a real script
executing real `systemctl`.
