# Gate executor run

- product commit: `46e44cb4934bcd271992d560bc462214a725c35c`
- idleleo sha256: `f2e32a8376c8a898d425ee66d1d5fb7b86c18b1485f0dd22f53c973fb1637d1a`
- bash oracle: `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` / install.sh `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- environment: PRETTY_NAME="Ubuntu 22.04.5 LTS"; systemd=offline; euid=1234
- generated: 2026-12-23T10:04:55.498349+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | BLOCKED | 2 | 0.18 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | BLOCKED | 2 | 0.15 | root + jq + real xray for -test |
| F03 | B | BLOCKED | 2 | 0.14 | root + jq + real xray for -test |
| F04 | B | BLOCKED | 2 | 0.14 | root + jq + real xray -test + nginx -t |
| F05 | B | BLOCKED | 2 | 0.13 | root + nginx with stream module |
| F06 | B | BLOCKED | 2 | 0.13 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 1.39 | sandbox root only |
| F08 | A | PASS | 0 | 2.14 | sandbox root only (stub xray records argv) |
| F09 | A | FAIL | 1 | 0.59 | sandbox root + nginx -t |
| F10 | A | FAIL | 1 | 1.91 | sandbox root + nginx -t |
| F11 | B | BLOCKED | 2 | 0.15 | root + systemd + journald |
| F12 | B | BLOCKED | 2 | 0.17 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | FAIL | 1 | 16.89 | sandbox root + loopback HTTP manifest |
| F14 | B | BLOCKED | 2 | 0.17 | root + systemctl + openssl + loopback release origin |
| F15 | B | BLOCKED | 2 | 0.16 | root + jq + setpriv + real xray StatsService |
| F16 | B | BLOCKED | 2 | 0.17 | root + setpriv + loopback GeoData origin |
| F17 | B | BLOCKED | 2 | 0.15 | root + real UDP DNS + iptables shims |
| F18 | A | FAIL | 1 | 1.25 | sandbox root only |
| F19 | B | BLOCKED | 2 | 0.15 | root (legacy roots) |
| F20 | B | BLOCKED | 2 | 0.14 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | BLOCKED | 2 | 0.15 | root + systemd + real xray |
| F22 | B | BLOCKED | 2 | 0.13 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 3.81 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 3.09 | sandbox root only |
| F25 | B | BLOCKED | 2 | 0.15 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | BLOCKED | 2 | 0.12 | root (legacy root) |
| F27 | B | BLOCKED | 2 | 0.15 | root (sandbox root) |
| F28 | B | BLOCKED | 2 | 0.13 | root + real xray binary |

PASS=4 FAIL=4 BLOCKED=20
