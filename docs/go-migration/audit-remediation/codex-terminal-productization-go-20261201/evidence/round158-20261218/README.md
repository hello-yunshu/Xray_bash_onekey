# Round158 evidence — add/remove user signals, non-interactive contract, five-command six-language output

Date: 2026-12-18. Branch: `work/go-hardening-parity-20261119`.
HEAD: `0fbd8e4ddab02b98ddc998c89b208a39d412c016` (parent `688946093`, Round157b docs).
Product code: **unchanged by this round**. Only this evidence tree plus the round report
and the D2/impact-map document were added.

## What is here

| File | Content |
|---|---|
| `p1a-user-signal-matrix.json` | 40 real-PTY cases: add-user input / confirm / advanced-UUID pages and remove-user object-selection / confirm pages, `zh`+`en`, four cancellation variants each |
| `p2-noninteractive-matrix.json` | 36 non-TTY cases: `stdin=/dev/null`, pipe, stdin+stdout redirect, `doctor --json` with empty-but-open stdin, `stats --json` |
| `p3-human-output-six-language.json` | 36 cases: default human output for `doctor`, `service status`, `update status`, `stats`, `xray logs show` (present + missing file) in `zh/en/fr/fa/ru/ko` |
| `raw/` | Verbatim PTY bytes for every P1-A case, ANSI included. The `.raw.log` suffix is the color gate's existing terminal-evidence classification; it is a captured terminal transcript, not product source |
| `harness/` | `pty_user_matrix.py`, `cli_matrix.py`, `run_matrix.sh`, `systemctl_emu` (copied from Round157 for the same shim semantics; not exercised by these read-only cases) |

## Environment

| Item | Value |
|---|---|
| OS / arch | Linux 6.18.5 / x86_64 |
| Python | 3.13.5 |
| Go toolchain | go1.27.4 linux/amd64 |
| Binary under test | `idleleo` SHA-256 `00795aa6c39869a7b33c29f0da7be50f7284dfc20e05e6035213bc1dccb1d379` |
| Xray-core | v26.11.9, SHA-256 `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` (release zip `Xray-linux-64.zip` SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`, matches the published `.dgst`) |
| Isolation | `unshare -rm`, tmpfs on `/var/log`, non-root uid 1000 |
| Fixture | product's own `xray install --binary … --container --no-service --mode none --transport ws --port 443`, plus one non-primary user `r158-user2` created with the product's own `xray user add` transaction |

## P1-A — add/remove user signal matrix (40/40 PASS)

Real PTY: `os.forkpty()` + `TIOCSWINSZ` 24×80, `TERM=xterm-256color`, no `NO_COLOR`.
Each case waits until the localized marker of the target page is on screen, then
injects exactly one of `kill(SIGINT)`, `\x03` (Ctrl-C), `\x04` (Ctrl-D/VEOF), `0`.

| Stage | Menu route | Marker asserted before the signal | zh/en × 4 signals | rc |
|---|---|---|---|---|
| add-user input | `2` → `a` | `menu.addUser.prompt` + `menu.addUser.uuidAutoWithAdvanced` | 8/8 PASS | SIGINT/Ctrl-C 130, EOF/`0` 0 |
| add-user confirm | `2` → `a` → name | `menu.confirm.addUser` + `menu.confirm.heading` | 8/8 PASS | 同上 |
| add-user advanced UUID | `2` → `a` → name → `a` | `menu.prompt.newUUID` + `menu.addUser.uuidPrompt` | 8/8 PASS | 同上 |
| remove-user object selection | `2` (no object chosen) | `menu.users.chooseObject` + `menu.users.promptShort` | 8/8 PASS | 同上 |
| remove-user confirm | `2` → `2` (non-primary) → `r` | `menu.userChange.confirmRemove` + `menu.userChange.removeApply` | 8/8 PASS | 同上 |

Assertions per case: exact rc with no terminating signal, the full localized
marker visible **before** injection, no `committed` row and no `COMMITTED` token,
and a byte-identical root snapshot (`sha256/mode/uid/gid/size` per file) —
`changedPaths=[]` in all 40 cases.

Observed shapes worth recording (not defects):

- `0` on an input or confirmation page prints the localized `menu.cancelled`
  frame; on the users page `0` means "back" and prints no cancellation frame.
- `0` on the advanced-UUID page returns to the confirmation page instead of
  aborting the flow (staged value preserved); it still never dispatches. The
  harness walks out with `0` until the menu exits and records rc 0.
- EOF is sticky: once the scanner sees VEOF every later read returns EOF, so the
  menu unwinds and exits rc 0 without any write.

## P2 — non-interactive contract (36/36 PASS)

Six languages × six shapes:

| Shape | rc | Asserted |
|---|---|---|
| `stdin=/dev/null`, no subcommand | 2 | localized `no_tty` on stderr, usage on stdout, no menu prompt, no ANSI |
| `stdin=pipe` with `2\na\n…\n1\n` | 2 | same refusal; piped bytes are never treated as menu input |
| stdin from a regular file, stdout to a pipe | 2 | same refusal |
| `doctor --json`, stdin `/dev/null` | 0 | one parseable JSON document on stdout, empty stderr, no menu/prose |
| `doctor --json`, stdin empty **but left open** | 0 | exits well before the 60 s timeout: `--json` never waits for input |
| `stats --json`, stdin `/dev/null` | 3 | stdout empty, localized `cli.stats.nolisten` on stderr |

## P3 — five commands, six languages (36/36 PASS)

| Command | Output class | Result | Sandbox boundary |
|---|---|---|---|
| `doctor` | localized | six languages render their own `cli.doctor.check.*` rows; rc 0 | sandbox root: service/nginx/certificate checks SKIPPED; no host systemd query |
| `service status` | stable constant | identical English constant `service commands operate on the real system only (--root must be /)`, rc 2 | **not localized**; real service control NOT_RUN |
| `update status` | machine contract | identical `configured/channel/installPath/current/sha256/appliedAt` rows, rc 0 | **not localized** by design; channel not configured |
| `stats` | localized | `cli.stats.nolisten` in each language, rc 3 | `stats/api.listen` not configured: no live counters |
| `xray logs show --kind access` | raw pass-through | fixture log lines identical across languages, rc 0 | fixture log, not a real node log |
| `xray logs show` with no log file | localized | localized `operation_failed:` prefix, rc 1 | file-level failure only |

Each row also asserts: process exits before timeout, exact rc, no ANSI escape in
default output, no rendered `menu.*` key.

## Explicitly NOT_RUN / BLOCKED (not PASS)

| Item | Status | Reason |
|---|---|---|
| Real systemd service start/stop/restart and `service` output | **NOT_RUN** | no root/PID1/systemd in this sandbox; `service` refuses a sandbox root by design |
| Localization of `service` and `update` human output | **OPEN (recorded gap)** | product currently prints a Go error constant and `key=value` state; not changed in this round |
| Live traffic counters for `stats` | **NOT_RUN** | `stats/api.listen` unconfigured; no client data plane |
| Port change full client-handshake success page | **NOT_RUN** | Reality probe needs direct `example.com:80/443`; this sandbox has HTTP-proxy egress only (unchanged from Round157b) |
| Trusted positive component update (signed manifest apply) | **BLOCKED** | production Ed25519 private key is not available |
| Round147 360 display combinations on this SHA | **NOT_RERUN** | product/display files changed since `df8db2579`; impact map in the D2 document |
| Windows Terminal / phone SSH / physical terminal / native RTL | **NOT_TESTED** | no such device |

## Reproduce

```bash
go build -o /tmp/idleleo ./cmd/idleleo
sha256sum /tmp/idleleo   # expect 00795aa6…d379 in this environment
bash docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round158-20261218/harness/run_matrix.sh \
  /tmp/idleleo /path/to/xray
```

`run_matrix.sh` requires user namespaces (`unshare -rm`), creates everything under
`/tmp/r158-work`, and never touches `/` or a production host.
