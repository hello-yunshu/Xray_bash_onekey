# D2-14 same-root certificate evidence — round17, 2026-12-07

## Scope and result

This package records one disposable Ubuntu 24.04 Docker/systemd root in which the frozen Bash certificate status page was captured, then the Go Bridge ran prepare → validate → activate, followed by the Go ordinary-menu certificate status and certificate cleanup preview. The complete R05 runner returned `inside_exit=0` (`logs/runner-exit.txt`). It did not use a production VPS and no product code, Guard, acceptance threshold, Bash ownership marker, or SSL cron was changed.

**D2-14 remains PARTIAL.** The run proves the Bridge's state transition and that the Go menu showed real certificate and scheduler state. It does not prove an actual orphan-certificate deletion or Bash cron renewal handoff:

- Bridge status is `COMMITTED`, but its audit verdict is `needs-fix`, with `nginx-unit-missing` and `permissions-etc-idleleo-cert-xray.key` findings. The nginx process was active; the fixture had no `nginx.service` unit file. The key mode was 0640 and the audit proposed 0640 → 0640. No audit finding was bypassed or rewritten.
- Cleanup ran in dry-run mode only: zero removals, four retained entries. There was no Go-issued, ownership-proven orphan pair to delete, so the destructive apply path was not run.
- Both seeded Bash project cron lines and the unrelated cron line were preserved byte-for-byte (before/after SHA-256 equal). This is not evidence that Go owns or has completed a Bash cron renewal handoff. The Go scheduler was active but had no configured renewal task/domain.
- The candidate was not compared with a trusted release manifest (`bridge-prepare.json` says `candidate-unpinned`). Source/build provenance and artifact hash are recorded, but this is not release-signature verification.

## Real service/data-plane evidence

- Bash and Go status pages were captured through PTYs; see `pty/`. The Go page reported the real certificate valid, 89 days remaining, scheduler yes, timer active, task no.
- The same test certificate pair remained unchanged across the Bridge and menu checks: see `logs/cert-pair-before.sha256` and `logs/cert-pair-after.sha256`.
- HTTPS through Nginx returned HTTP 200 with the temporary QA trust root (`sslVerify=0`) both before and after activation: `logs/tls-client-before.txt`, `logs/tls-client-after.txt`.
- The local VLESS WS Xray client traversed Nginx and reached the local HTTP origin: HTTP 200, 46 bytes. Xray/Nginx were active; config checks are in `logs/xray-config-test.log` and `logs/nginx-config-test.log`.
- This was an isolated test domain/certificate and local client path, not a public CA renewal test.

## Reproduction and files

- `replay/run_host.sh` and `replay/run_inside.sh` are the runner copies. Helpers are in the same directory. They are retained for review; re-running requires the original prepared remote workspace, frozen fixture, pinned build and Docker image. The local machine did not run Docker for this test.
- `attempts/chronology.md` explains why R01–R04 failed and why R05 is the complete run. Failed attempts are kept as received except for privacy path redaction; do not count their partial outputs as R05 assertions. Their captures retain raw ANSI bytes and use the `.failed.pty.log` suffix so the repository color-output audit classifies them as terminal evidence. In `logs/nginx-access-after.log`, only the browser-version token `Chrome/<IPv4-shaped-version>` was replaced with `Chrome/[version-redacted]` after the public-IP hygiene scanner interpreted the version-shaped token as an address; request paths, status codes, byte counts, and loopback client fields are unchanged.
- Raw private key/certificate material, raw runtime configs, and share URIs are not included. File paths referring to the operator home were replaced with `<redacted-home>` markers in copied evidence. Replay helper source necessarily contains URI/UUID redaction patterns; these are code literals, not captured credentials.
- The build container digest was only available in the handoff note as abbreviated `sha256:6c84…f99bd5`; the exact full digest was not preserved in the captured evidence. This limitation is explicitly retained in `build-provenance.json`.

## Integrity

Run from this directory:

```bash
sha256sum -c SHA256SUMS
python3 verify_index.py
```

`evidence-index.json` lists every evidence file except itself and `SHA256SUMS`, with size and SHA-256. Path redaction was applied before producing the hashes.
