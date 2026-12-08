# Round25 certificate renewal inventory evidence

This is a read-only audit implementation check. It does **not** transfer the
renewal writer, remove cron entries, issue a certificate, or prove a full
Bash-to-Go handoff.

## Runtime and commands

- Host: Ubuntu `192.168.3.223`; Go ran in the cached `golang:1.27.4` Docker image.
- Build: `GOFLAGS=-buildvcs=false go build -o /out/idleleo ./cmd/idleleo`.
- Regression: `GOFLAGS=-buildvcs=false go test ./internal/legacybridge ./internal/cli -count=1`.
- The resulting binary SHA-256 is in `binary.sha256`.
- `audit-single-writer.json` is a disposable synthetic Bash-owned root with one
  root `ssl_update.sh` cron entry, explicit `HOME`, one domain config, an
  explicit ACME directory and webroot, and a mode-0600 account key.
- `audit-multiple-writers.json` adds a systemd unit invoking `acme.sh --cron`.
  The audit reports the extra source and marks the inventory incomplete. The
  migration verdict is unchanged, because this inventory is not a migration
  verdict or writer handoff.
- A pre-existing `idleleo-schedule.service` is also treated as a potential
  writer until its enabled certificate job can be inspected; the scanner does
  not assume its timer is disabled.
- `before.sha256` and `after.sha256` show the root crontab and account key were
  unchanged by both CLI audit runs. `verdict-single.txt` and
  `verdict-multiple.txt` show that adding an extra writer did not silently
  change migration classification.

The fixture contains synthetic account-key material; its fingerprint is not a
production credential. No public CA, production host, or installed service was
used.
