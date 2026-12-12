# Phase 04 isolated runtime qualification

- Workspace HEAD: `05293fdf27f861117dc5a31e15826954664386ee` (workspace included parallel uncommitted changes; no shared source snapshot commit existed).
- Command: `/tmp/xray-terminal-productization-20261129/phase04/run.sh`; launcher: `tests/go-parity/phase04/run_phase04_container.sh`.
- Result: launcher exit 1, 42 assertions passed, 1 failed.
- Isolation: unique Docker image `xray-phase04-qual-20261129` (image ID `sha256:1d34c988fadea9e2787811544a8b4d85e1fdfc000047897c13f9454d1ceaafae`); container name `xray-phase04-e2e-20261129-<launcher pid>`, removed by launcher EXIT trap; Go builder container removed by wrapper script. No pre-existing containers were stopped or removed.
- Real components: Ubuntu 24.04 pinned base digest; real Nginx daemon; cached real Linux/arm64 Xray executable (SHA-256 below); actual Xray process was started against the stats API fixture and produced a live inbound counter. Service restart fixture intentionally uses `sleep infinity` for Xray unit state transitions, so service lifecycle assertions do not claim a real Xray systemd restart.
- Product assertions exercised real signed local update manifests, binary installation and hash verification, rollback-preserving bad SHA/interrupted/non-ELF/downgrade paths, tmpfs disk-full, scheduler-driven update, cert-triggered Nginx reload, real systemd service operations, and Xray stats.
- Failed assertion: the test expected the short-lived certificate schedule result to be `degraded`, but actual result was `failed`: `fullchain.pem expires in 9 days; certDomain is not configured; run 'idleleo schedule install --cert-domain <domain>'`. The phase fixture creates a 10-day certificate but never configures `certDomain`; this looks like a fixture prerequisite mismatch, not evidence that the product returned the expected degraded state. No code or test threshold was changed.
- The launcher also emitted `umount: /mnt/full: target is busy` during tmpfs cleanup; it did not prevent subsequent checks, and the container was removed after the run.
- Full command log: `run.log`; individual JSON/log outputs: `evidence/`. No credentials or signing private key were exported; keypair was generated inside the disposable container and destroyed with it.

Log SHA-256: `57525e8a9b594b61f0ef5c9b17fda1ed04342ff8b9862da7a5497de537159bfd`

Binary SHA-256:
- current workspace source, base version: `e0bdfa5b83978c420a77e3ae4d6a1b74107ad7cfb9877ae8ecc601f82a70cd49`
- current workspace source, 0.3.0 test version: `56f35d30a9d5d0772828e89d752344bc72aeeb7f8a3d88889ba06638224516a8`
- current workspace source, 0.4.0 test version: `024df068ed2051f67c2fa07a5de6086e63cc48c577031724273224990ef58b3e`
- Xray Linux/arm64: `c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a`
