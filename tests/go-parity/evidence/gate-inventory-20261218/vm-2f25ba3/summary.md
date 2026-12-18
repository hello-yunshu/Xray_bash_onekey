# Gate executor run

- product commit: `2f25ba36133ef709cb9e045eaa1a1670fc756a44`
- idleleo sha256: `5a02bff17ff07e76e6fdfc1c1cb35d670b2c7d2bd3d0da92c6f9c03c60fcfebf`
- bash oracle: `3b2a5045fec4535e189a0b25ca27dc534945bab5` / install.sh `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`
- environment: PRETTY_NAME="Debian GNU/Linux 13 (trixie)"; systemd=degraded; euid=0
- generated: 2026-12-18T16:24:15.551482+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | FAIL | 1 | 27.85 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 10.62 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 16.24 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 16.97 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 2.24 | root + nginx with stream module |
| F06 | B | PASS | 0 | 7.25 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 5.26 | sandbox root only |
| F08 | A | PASS | 0 | 6.57 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 10.84 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 6.09 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 16.87 | root + systemd + journald |
| F12 | B | PASS | 0 | 39.31 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 10.15 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 15.79 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 31.39 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 6.55 | root + setpriv + loopback GeoData origin |
| F17 | A | PASS | 0 | 33.21 | sandbox root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 6.13 | sandbox root only |
| F19 | B | PASS | 0 | 6.05 | root (legacy roots) |
| F20 | B | FAIL | 1 | 90.47 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 46.81 | root + systemd + real xray |
| F22 | B | PASS | 0 | 6.87 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 16.63 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 4.63 | sandbox root only |
| F25 | B | PASS | 0 | 6.99 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 1.5 | root (legacy root) |
| F27 | B | PASS | 0 | 3.19 | root (sandbox root) |
| F28 | B | PASS | 0 | 1.69 | root + real xray binary |

PASS=26 FAIL=2 BLOCKED=0
