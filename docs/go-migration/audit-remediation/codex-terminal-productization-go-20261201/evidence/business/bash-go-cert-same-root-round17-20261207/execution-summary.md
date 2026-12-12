# R05 execution record

## Execution command and return code

The remote host alias was `windows-ubuntu` (`ubuntu-lts`). The host runner created the disposable Docker/systemd container and invoked the inside runner. The retained reproducible invocation is `bash <redacted-home>/xray-go-work/d2-14-round17/run_host.sh`; this user-home path is redacted in the local replay copy. Host runner completed with exit code 0; in-container runner recorded `inside_exit=0`.

The in-container script performed:

1. Frozen Bash PTY certificate status and baseline certificate/cron/TLS/Xray captures.
2. Go Bridge `prepare`, `validate`, `activate`, then `status`.
3. Go ordinary-menu certificate status and cleanup preview using corrected PTY inputs.
4. Post-activation TLS/Xray client probes, service/config checks, and cert/cron hash comparison.

Exact command transcripts/outputs are retained in `logs/runner.log`, Bridge JSON files, PTY captures and service/client logs. The host removed the disposable container and Docker network on exit.

## R05 results

- Bridge prepare/validate/activate/status: reached `COMMITTED`; audit verdict remained `needs-fix`.
- Xray config test: successful; Nginx config test: successful; both services active.
- HTTPS client: curl exit 0, HTTP 200, `sslVerify=0` before and after.
- Xray client through Nginx to local origin: curl exit 0, HTTP 200, 46 bytes.
- Certificate pair SHA-256: unchanged before/after.
- Cron SHA-256: unchanged before/after.
- Go certificate cleanup: dry-run, 0 remove, 4 keep; no apply/delete.
- Renewal handoff: not completed. Scheduler active, renewal task absent; Bash renewal cron retained.
