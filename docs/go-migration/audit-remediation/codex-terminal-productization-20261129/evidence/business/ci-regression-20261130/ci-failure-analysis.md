# Test Install security-regression failure analysis

Date: 2026-11-30
Failed Actions run: 46284885250 (`Test Install`), head `ab3557f6eaf96a813db7c91c75102ee7563ac2ac`.

## Remote result

`security-regression` failed in `Run Phase 1 regression tests`. The install-mode matrix, minimal bootstrap, true-fresh modes, and other listed install jobs passed. The workflow's failed-step log only showed the final exit status because the test scripts are quiet on success; it did not identify the last Bash test.

## Reproduction and root cause

Replayed the workflow's Phase 1 command block in Ubuntu 24.04. It stopped at `.github/test/test_relay_node.sh`: 111 assertions passed, while `fn_has nginx_update nginx_update_relay` failed. The product's `nginx_update()` already calls `nginx_update_relay` for relay role. The test helper piped the large `declare -f` output into `grep -q` while `pipefail` was enabled. On Linux, grep's early exit closes the pipe and `declare` receives SIGPIPE, so the valid match is reported as false. The same helper pattern existed in `test_geodata_native.sh`; adjacent function-body probes had the same risk.

Changed the match commands to read the complete input (`grep ... >/dev/null`). The substring assertions remain identical. Ubuntu repeat: 30/30 relay test runs pass after the change. `test_geodata_native.sh` passes 214 assertions with one expected real-Xray skip; `test_reality_min_client_ver.sh` passes 12; the ANSI scan/runtime suite passes 76 and reports `production-risk=0`.

The ANSI scanner also needed accurate source classification for this product: literal escapes in the one Go terminal renderer are intentional, Go `_test.go` assertions are tests, and files under this task's actual `evidence/pty/` are captured transcripts. These specific categories are explicit. Production source outside `internal/cli/menu_terminal.go` continues to be classified as production-output-risk, with the zero-risk gate unchanged.

## Replay limit

A further complete Phase 1 replay in the local Ubuntu container could not be treated as CI-equivalent: the container runtime denies `chown` on its mounted `/var/log/xray` during `test_phase1_safety.sh`; running as root also invalidates a permission fixture. These are local replay limitations, not accepted as passing evidence. Trigger the repository workflow on the new pushed commit to obtain the authoritative runner result.
