# Gate executor run

- product commit: `2f25ba36133ef709cb9e045eaa1a1670fc756a44`
- idleleo sha256: `5a02bff17ff07e76e6fdfc1c1cb35d670b2c7d2bd3d0da92c6f9c03c60fcfebf`
- bash oracle: `3b2a5045fec4535e189a0b25ca27dc534945bab5` / install.sh `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`
- environment: PRETTY_NAME="Debian GNU/Linux 13 (trixie)"; systemd=degraded; euid=0
- generated: 2026-12-18T16:28:33.279843+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | FAIL | 1 | 35.83 | root + systemd + xray + curl + outbound loopback network |

PASS=0 FAIL=1 BLOCKED=0
