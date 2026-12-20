# Multi-version Xray gate (2026-12-21)

- Runner: `tests/e2e-diff/run_xray_versions.sh` (`E2E_RUN_ID=versions-20261221`).
- Host Docker: linux/arm64 containers (Apple Silicon), image built from `tests/e2e-diff/image/Dockerfile`,
  Go `1.27.4`, real systemd; `idleleo` built from the committed tree (`buildvcs=false`).
- Releases fetched from GitHub `XTLS/Xray-core`: `v26.11.9`, `v26.10.31`, `v26.10.21`
  (`Xray-linux-arm64-v8a.zip`); SHA-256 and binary version in `xray-versions.json`.
- Result: **PASS** for all three: `xray -test` config parse PASS and a real deployment plus
  client business request PASS (`deployVerdict=PASS`, `client-business-request`).
- `xray.config.json` is the generated Reality config with `privateKey` redacted before commit;
  no other file contains secret material.
- Boundary: native arm64 Docker containers on macOS (not a public VPS, not x86_64 host).
