# Gate executor run

- product commit: `1c05b26a831fc9781aadf2a791ef3b5522304c37`
- idleleo sha256: `88c683fb3a427bddf0d1ca955028d18f592ffdaa4a01f39dc1c47630e92cb62c`
- bash oracle: `3b2a5045fec4535e189a0b25ca27dc534945bab5` / install.sh `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`
- environment: PRETTY_NAME="Debian GNU/Linux 13 (trixie)"; systemd=running; euid=0
- generated: 2026-12-19T20:24:05.646024+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 44.39 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 9.75 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 13.74 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 15.69 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 1.68 | root + nginx with stream module |
| F06 | B | PASS | 0 | 5.66 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 3.77 | sandbox root only |
| F08 | A | PASS | 0 | 4.36 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 7.8 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 4.5 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 15.42 | root + systemd + journald |
| F12 | B | PASS | 0 | 34.73 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 9.18 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 10.28 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 26.03 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 3.12 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 27.33 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 3.56 | sandbox root only |
| F19 | B | PASS | 0 | 4.21 | root (legacy roots) |
| F20 | B | PASS | 0 | 76.32 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 23.6 | root + systemd + real xray |
| F22 | B | PASS | 0 | 6.11 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 15.12 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 3.21 | sandbox root only |
| F25 | B | PASS | 0 | 4.69 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 1.28 | root (legacy root) |
| F27 | B | PASS | 0 | 2.7 | root (sandbox root) |
| F28 | B | PASS | 0 | 1.38 | root + real xray binary |

PASS=28 FAIL=0 BLOCKED=0
