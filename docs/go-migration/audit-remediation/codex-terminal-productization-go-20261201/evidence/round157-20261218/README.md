# Round157 evidence — real-PTY signal matrix, write-result pages, update-preflight gate

Date: 2026-12-18. Branch: `work/go-hardening-parity-20261119`.
Base commit before this evidence: `be378aca3` (docs-only round157 CI reconciliation).

This directory contains only evidence and its harness. No product code was changed
for this round.

## What is here

| File | Content |
|---|---|
| `pty-matrix.json`–derived `p1a-signal-matrix.json` | 32 real-PTY cases: port input/preview and backup-restore archive/preview, `zh` + `en`, four cancellation variants each |
| `p1c-write-success.json` | 24 real-PTY cases: backup create / restore / user add / port change result pages in `zh`, `en`, `fr`, `fa`, `ru`, `ko` |
| `p1b-update-preflight.json` | 13 read-only `update preflight` cases: missing, malformed, wrong-prefix, untrusted-key signatures, plus one run under the documented test anchor |
| `raw/` | Verbatim PTY bytes (ANSI included) or CLI stdout/stderr for every case. PTY files keep the `.raw.log` suffix because `.github/test/test_color_output.py` classifies that suffix under the audit evidence tree as terminal evidence (a raw capture is terminal output, not product source) |
| `harness/` | `pty_matrix.py`, `update_preflight.py`, `run_matrix.sh`, `systemctl_emu` |

## How the PTY evidence is produced

- The real binary is forked with `os.forkpty()`; the master side immediately sets
  `TIOCSWINSZ` to **24 rows × 80 columns**. Round155 showed that a 0×0 winsize
  makes the product treat the PTY as non-interactive.
- Navigation uses the real menu, never a direct function call:
  port change = `1` (node/share) → `4` (public port); restore = `6` (maintenance)
  → `3` (backups) → `3` (restore); user add = `2` (users) → `a`; backup create =
  `6` → `3` → `1`.
- A case waits until the localized marker of the target page is actually visible,
  then injects exactly one of: `kill(SIGINT)`, the terminal byte `\x03`
  (Ctrl-C → tty `ISIG`), the terminal byte `\x04` (Ctrl-D / VEOF), or `0`
  (menu-level cancel). No sleep-and-hope input.
- Assertions are computed from the captured bytes and from a full root snapshot
  (`sha256`, mode, uid, gid, size per file, before and after), not from fixtures:
  exact `rc`, localized markers resolved from `internal/i18n/catalog.json`,
  absence of any success/commit marker, `changedPaths`, and no unresolved
  `menu.*` keys or `%!`/`%s` leakage.
- The target port for port cases is a freshly probed free port, so a leftover
  listener can never be mistaken for success.

## Sandbox and service emulation (limits you must read)

- Fixtures are disposable roots produced by the product itself:
  `xray install --container --no-service`. Two templates: `mode=none
  transport=ws`, and `mode=reality transport=raw`.
- The session runs inside `unshare -rm` with **tmpfs over `/var/log`** (so the
  canonical `/var/log/xray` paths are writable) and tmpfs over `/usr/local/sbin`
  (the product resolves `systemctl` from a fixed PATH whose first entry is
  `/usr/local/sbin`).
- `systemctl` is a **shim**, not systemd: it records every call and starts the
  **real Xray-core** binary for `restart xray`. So `xray -test`, config
  regeneration, restart, and readiness checks are real code paths, but the
  evidence is labelled `SERVICE_EMULATED`. It is not a systemd-host PASS and not
  a production claim.
- Xray-core `v26.11.9` was downloaded from the official release and its sha256
  matched the published `.dgst`; the hash is recorded in each matrix JSON.
- The full `menu.port.result.okClientTitle` page (client handshake verified)
  requires the Reality probe to reach `example.com:80/443`. Direct egress is
  blocked in this sandbox (only an HTTP proxy is reachable and the product's
  spawned Xray client does not use it), so that variant is **NOT_RUN**. The
  six-language port page recorded here is the product's genuine committed
  result: `配置已提交，业务验证未完成` / `Configuration committed; business check
  incomplete`.

## How to reproduce

```bash
go build -o /tmp/idleleo ./cmd/idleleo
bash docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round157-20261218/harness/run_matrix.sh \
  /tmp/idleleo /path/to/xray
python3 docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round157-20261218/harness/update_preflight.py \
  --binary /tmp/idleleo --repo . --work /tmp/p1b-work \
  --evidence docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/round157-20261218 \
  --template /tmp/r157-work/templates/ws
```

`run_matrix.sh` requires user namespaces (`unshare -rm`) and creates and destroys
its sandbox roots under `/tmp/r157-work`; it never touches `/` or a production
host.
