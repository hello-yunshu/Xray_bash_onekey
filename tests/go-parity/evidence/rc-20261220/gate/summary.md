# Gate executor run

- product commit: `e4067146c68209cdecdb0e1487bb92daa69c7261`
- idleleo sha256: `d67757c5a964d533f8ddcbe55526f950e4a1c8b676fb93fc3543e9753fb39038`
- bash oracle: `3b2a5045fec4535e189a0b25ca27dc534945bab5` / install.sh `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`
- environment: PRETTY_NAME="Debian GNU/Linux 13 (trixie)"; systemd=running; euid=0
- generated: 2026-12-19T17:29:01.371836+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 48.58 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 11.33 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 15.6 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 18.35 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 1.66 | root + nginx with stream module |
| F06 | B | PASS | 0 | 7.68 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 5.5 | sandbox root only |
| F08 | A | PASS | 0 | 6.65 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 11.43 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 6.52 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 15.06 | root + systemd + journald |
| F12 | B | PASS | 0 | 35.73 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 10.89 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 13.55 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 26.04 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 7.06 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 35.14 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 6.41 | sandbox root only |
| F19 | B | PASS | 0 | 6.1 | root (legacy roots) |
| F20 | B | PASS | 0 | 76.17 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 29.82 | root + systemd + real xray |
| F22 | B | PASS | 0 | 7.02 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 15.97 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 5.04 | sandbox root only |
| F25 | B | PASS | 0 | 7.39 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 1.49 | root (legacy root) |
| F27 | B | PASS | 0 | 3.3 | root (sandbox root) |
| F28 | B | PASS | 0 | 2.01 | root + real xray binary |

PASS=28 FAIL=0 BLOCKED=0
