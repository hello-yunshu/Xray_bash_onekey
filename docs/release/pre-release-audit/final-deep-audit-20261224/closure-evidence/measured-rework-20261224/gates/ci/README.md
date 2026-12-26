# Final-head GitHub Actions archive

Captured at 2026-12-26T10:58:50Z for:

- Repository: `hello-yunshu/Xray_bash_onekey`
- Archived head commit: `a42fedf8ef525f90053279bad9e6a501243d29e4` (E5, parent `1f82a02a2c1d15f91ff6b24d6a1912fe3fe9dbcf`)
- Pull request: #254 `OPEN`, `mergedAt = null`, `mergeStateStatus = CLEAN`, head `a42fedf8ef525f90053279bad9e6a501243d29e4` (branch `fix/final-deep-audit-20261224-closure`)

## Runs on `a42fedf8ef525f90053279bad9e6a501243d29e4`

| Event | Workflow | Run ID | Conclusion | URL |
| --- | --- | --- | --- | --- |
| pull_request | Go parity stage gate | 51935028968 | success | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935028968 |
| pull_request | Go preview qualification (NOT FOR RELEASE) | 51935028967 | success | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935028967 |
| pull_request | Go production parity release qualification | 51935028972 | success | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935028972 |
| pull_request | Go real-root change acceptance (container) | 51935028958 | success | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935028958 |
| pull_request | Privacy Guard | 51935028985 | success | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935028985 |
| pull_request | Test Install | 51935028963 | success (attempt 3) | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935028963 |
| push | Privacy Guard | 51935023037 | success | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935023037 |
| push | Privacy Guard | 51935023702 | success | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/51935023702 |

All 8 workflow runs above completed with `conclusion=success`. The machine-readable snapshots are in `runs-a42fedf.json` and `pr-254-a42fedf.json`.

## Test Install retry record

- Attempt 1: failed only in `True Fresh Mode (ws_grpc_xhttp)` because the installer's `curl` download of `raw.githubusercontent.com/.../v3.3.7/config/vless_tls.json` returned HTTP 503 three times. All other Test Install jobs passed, including `security-regression`, `True Fresh Mode (tls)`, `release-gate` dependencies, and `release-candidate-gate` skipped by design on PR/push.
- Attempt 2: same job failed again with HTTP 503 on the same external raw download.
- Attempt 3: `True Fresh Mode (ws_grpc_xhttp)` succeeded; `release-gate` succeeded; the whole run concluded `success`. `release-candidate-gate` is skipped by design because `inputs.candidate_commit` is empty on PR/push runs (see comment in `.github/workflows/test-install.yml`).
- The earlier commit `1f82a02a2c1d15f91ff6b24d6a1912fe3fe9dbcf` had a deterministic `security-regression` failure (`no README/doc example carries a literal ANSI escape (found 1)`) caused by the raw backslash-escape literal in `14-RELEASE-READINESS.md`; that literal was removed in `a42fedf8ef525f90053279bad9e6a501243d29e4`, and `security-regression` then passed.

## Archive commit note

This `gates/ci/` directory is added by a docs/evidence-only commit after `a42fedf8ef525f90053279bad9e6a501243d29e4`. That follow-up commit triggers its own CI runs on the new final head; those final-head run URLs and conclusions are recorded in the final delivery report. The archived snapshot above is for the last product/evidence commit `a42fedf8ef525f90053279bad9e6a501243d29e4`.
