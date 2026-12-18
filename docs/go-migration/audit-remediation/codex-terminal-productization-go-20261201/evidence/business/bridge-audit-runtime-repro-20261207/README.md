# Bridge audit runtime reproduction · 2026-12-07

This package preserves a pre-fix `.223` disposable Docker run that exposed two
false/ineffective bridge audit results. It is a reproduction record, not proof
that the follow-up code has passed a same-root runtime rerun.

## Run identity and outcome

- Candidate binary SHA-256: `680c4c8da90c745247d1591ad525078b03481550348f5d3b2498a6a72e730a07`.
- Docker image ID: `sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a`.
- Disposable container runner exit: `0`; `bridge-activate.json` recorded `COMMITTED`.
- Xray and Nginx were active after activation; TLS client probe was HTTP 200 with
  `sslVerify=0`; Xray-over-WebSocket client probe was HTTP 200 with 46 bytes.
- Certificate pair and cron hashes were compared before and after activation;
  the shell completed those strict `diff` assertions successfully.

## Defects reproduced

`bridge-audit.json` returned `needs-fix` with:

1. `nginx-unit-missing`, although the Debian/Ubuntu package unit was supplied
   from the systemd vendor directory rather than `/etc/systemd/system`.
2. `private key is group/other readable: 0640 -> 0640`, with old and new GID
   both `65534`. The Xray unit ran as root, so the plan neither reduced the
   key to owner-only access nor corrected its group.

The follow-up changes at `aec743dc6` search systemd vendor-unit locations while
confining symlink resolution to the selected root, and derive private-key mode
from the Xray service identity. The permission applier also now permits an
explicit group change to GID 0. New regression tests cover the root-only key
policy, the matching service-group policy, Ubuntu-style vendor units, and
rejection of a vendor-unit symlink that escapes an alternate root.

## Evidence files

`logs/` contains the captured bridge audit, prepare, activate and status JSON,
runner result, before/after service state, certificate/cron digests and TLS
probes. The raw JSON is from the pre-fix candidate above. It does not establish
that the current candidate fixed these findings; `.223` currently has only
about 502 MB free and its root filesystem is full, so a safe fresh Docker rerun
is deferred until the shared host has capacity.

This fixture uses local test certificates and isolated clients. It is not a
public CA test, production VPS test, Bash renewal handoff, or evidence that the
Go cleanup/renewal menu is complete on the migrated root.
