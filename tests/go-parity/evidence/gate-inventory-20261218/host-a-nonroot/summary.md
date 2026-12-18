# Gate executor run

- product commit: `86e5c6a20644972242a55b1abeefd6e8b19b0fb0`
- idleleo sha256: `9b8a06e9015215316b379a7b40cd0adafcc30618f73f3362b329007fb5d0153e`
- bash oracle: `3b2a5045fec4535e189a0b25ca27dc534945bab5` / install.sh `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`
- environment: PRETTY_NAME="Debian GNU/Linux 13 (trixie)"; systemd=offline; euid=1000
- generated: 2026-12-18T16:20:44.400610+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F07 | A | PASS | 0 | 0.72 | sandbox root only |
| F08 | A | PASS | 0 | 0.82 | sandbox root only (stub xray records argv) |
| F09 | A | FAIL | 1 | 0.27 | sandbox root + nginx -t |
| F10 | A | FAIL | 1 | 0.98 | sandbox root + nginx -t |
| F13 | A | FAIL | 1 | 2.16 | sandbox root + loopback HTTP manifest |
| F18 | A | PASS | 0 | 0.78 | sandbox root only |
| F23 | A | FAIL | 1 | 1.92 | sandbox root only (six .mo catalogs) |
| F24 | A | FAIL | 1 | 1.52 | sandbox root only |

PASS=3 FAIL=5 BLOCKED=0
