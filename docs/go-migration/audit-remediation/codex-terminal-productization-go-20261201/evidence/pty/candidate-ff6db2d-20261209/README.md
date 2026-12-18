# Round22 candidate · real PTY matrix

## Frozen object and environment

- Candidate: Round22 `idleleo`, SHA-256 `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665`.
- Built and run on Ubuntu `192.168.3.223` in disposable privileged Docker containers using image `idleleo-e2e:24.04` (`sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a`), systemd, Xray 26.11.9 and the pinned Nginx fixture.
- The candidate remained read-only inside containers. The containers were removed after each run. No production host or VPS was touched.
- PTY captures are actual candidate output. PNGs are reconstructed from those captured bytes with the Ubuntu system default `monospace`; `system-default-font.txt` records the host font match. No CJK or other language font package was installed or added as a product dependency.

## Results

- Main screen and operation matrix: **66 PASS / 0 FAIL**, 38 PTY captures, 38 PNGs. See `summary.json` and `logs/inside.log`.
- Supplemental actual-role captures: the candidate installed a real relay with Nginx, forwarded an HTTP request through listener `18443` to the local backend on `19443`, and rendered the Chinese relay home; a separate node container rendered the Chinese 40×24 home. Both supplement checks passed; see `logs/supplemental-relay.log` and `logs/supplemental-narrow.log`.
- The main run installed a proxy node through the menu, observed active Xray, and verified the SOCKS client returned HTTP 301 with 167 bytes. It added a user and checked the runtime config, then cancelled another add and verified the config SHA-256 did not change. It changed the public port from 443 to 8443, verified Xray on the new port and a second real client request (HTTP 301, 167 bytes). An occupied listener produced an error result, preserved port 443 in that fixture and left the old client working.
- The supplemental relay run verified Nginx was active and a real HTTP request to `127.0.0.1:18443` returned the backend body. The relay home was captured immediately before that separate probe, so the screen correctly showed forwarding as unverified at capture time.
- The frame set covers six home languages, a six-language cancel result, 40/80/120 columns, 24/40 rows, ASCII, `NO_COLOR`, healthy/fault/new/legacy/relay states, users, add/confirm/result, remove preview, port preview, certificate and maintenance pages, success/error/cancel outcomes.

## 18-screen contract crosswalk

| Contract ID | Current candidate frame | Status |
|---|---|---|
| `home-healthy` | `pty/home-zh-80x24.png` | PASS; actual Chinese healthy state and live values |
| `home-narrow` | `supplemental/pty/home-narrow-zh-40x24.png` | PASS; actual Chinese 40×24 state |
| `home-new` | `pty/home-new-80x24.png` | PASS |
| `home-legacy` | `pty/home-legacy-80x24.png` | PASS |
| `home-fault` | `pty/home-fault-80x24.png` | PASS |
| `home-relay` | `supplemental/pty/home-relay-80x24.png` | PASS; real Nginx relay and local HTTP backend |
| `users` | `pty/users-80x24.png`, `pty/users-selected-80x24.png` | PASS; email identifier redacted |
| `add-user` | `pty/add-user-80x24.png` | PASS; input page |
| `remove-preview` | `pty/remove-preview-80x24.png` | PASS |
| `port-preview` | `pty/port-preview-80x24.png` | PASS |
| `result-ok` | `pty/result-ok-80x24.png` | PASS; successful apply plus live client probe |
| `result-error` | `pty/result-error-80x24.png` | PASS; real occupied-port failure and recovery warning |
| `result-partial` | `supplemental/result-partial/result-partial-en.png` | PASS for the contract's committed/unverified result class; captured from the actual public-port-change route. The real TLS-mode run had no client-probe verdict (it did not report a timeout), so the UI truthfully says unverified rather than copying the reference's example timeout text. See the supplemental PTY, state, listener, and TLS evidence. |
| `result-cancel` | `pty/result-cancel-80x24.png` | PASS; config hash unchanged |
| `maintenance` | `pty/maintenance-80x24.png` | PASS |
| `language` | `pty/language-80x24.png` | PASS; six language choices visible |
| `home-en` | `pty/home-healthy-80x24.png` | PASS |
| `home-ascii` | `pty/home-ascii-40x24.png` | PASS |

The independent visual review is recorded in [`visual-review-round22-20261209.md`](../../../visual-review-round22-20261209.md). After the `result-partial` supplement, independent QA marked all 18 contract IDs PASS. Its cause is recorded as the actual missing client-probe verdict, not as a timeout. A static design sample is never counted as a runtime frame.

## Privacy and replay

The PTY capture tool redacts UUIDs and share URIs. A test email in the user-list capture was also replaced with `<user>` before local evidence delivery and PNG rendering. Original pre-email-redaction text hashes are retained in `pre-email-redaction-sha256.txt`; the delivered PTY files were rescanned and contain no email address. The raw PTY and ANSI screen logs are stored as `.gz` files with their decompressed bytes preserved; the PNG renderer used the host's default monospace selection.

The source scripts used for these captures are in `scripts/`. They enforce the candidate SHA before launching the matrix and run only disposable `.223` containers. The main candidate summary and logs are separate from the supplemental relay and narrow-home logs so their PASS counts are not conflated.

Per-file integrity is recorded in [`evidence-index.json`](evidence-index.json) and `SHA256SUMS`; the two manifests exclude each other to avoid circular hashes. Verify from this directory with `shasum -a 256 -c SHA256SUMS`.
