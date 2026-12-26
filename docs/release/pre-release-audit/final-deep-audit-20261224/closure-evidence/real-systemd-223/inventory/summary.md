# Gate executor run

- product commit: `313acefcb0185f76bd0e526ae0e6a58bfc68b266`
- idleleo sha256: `68f805a6e8a96db565b09e91eac882a0714cdbd049f485973d7ff6379a4576c3`
- bash oracle: `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` / install.sh `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- environment: PRETTY_NAME="Ubuntu 26.04.1 LTS"; systemd=running; euid=0
- generated: 2026-12-24T08:39:33.135045+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 19.6 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 1.24 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 2.09 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 1.7 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 0.45 | root + nginx with stream module |
| F06 | B | PASS | 0 | 0.88 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 0.55 | sandbox root only |
| F08 | A | PASS | 0 | 0.66 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 1.23 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 0.73 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 4.23 | root + systemd + journald |
| F12 | B | PASS | 0 | 7.79 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 12.55 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 1.74 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 19.32 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 0.85 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 5.41 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 0.51 | sandbox root only |
| F19 | B | PASS | 0 | 0.56 | root (legacy roots) |
| F20 | B | PASS | 0 | 14.01 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 11.24 | root + systemd + real xray |
| F22 | B | PASS | 0 | 0.73 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 2.12 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 1.39 | sandbox root only |
| F25 | B | PASS | 0 | 0.64 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 0.2 | root (legacy root) |
| F27 | B | PASS | 0 | 0.41 | root (sandbox root) |
| F28 | B | PASS | 0 | 0.2 | root + real xray binary |

PASS=28 FAIL=0 BLOCKED=0
