# Gate executor run

- product commit: `2a161ed4d0a8a558bcd0a4b60c8182f603c2b4ea`
- idleleo sha256: `b1c50a9e4080e3720f9335788e40001942c2fb7fa5494b1773109f8aac860888`
- bash oracle: `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` / install.sh `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- environment: PRETTY_NAME="Ubuntu 24.04.5 LTS"; systemd=running; euid=0
- generated: 2026-12-23T15:19:20.141945+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 13.43 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 0.37 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 0.46 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 0.62 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 0.05 | root + nginx with stream module |
| F06 | B | PASS | 0 | 0.35 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 0.18 | sandbox root only |
| F08 | A | PASS | 0 | 0.24 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 0.39 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 0.41 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 0.41 | root + systemd + journald |
| F12 | B | PASS | 0 | 2.21 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 3.61 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 0.86 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 18.82 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 0.66 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 1.19 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 0.16 | sandbox root only |
| F19 | B | PASS | 0 | 0.21 | root (legacy roots) |
| F20 | B | PASS | 0 | 5.98 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 6.29 | root + systemd + real xray |
| F22 | B | PASS | 0 | 0.24 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 0.65 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 1.22 | sandbox root only |
| F25 | B | PASS | 0 | 0.21 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 0.06 | root (legacy root) |
| F27 | B | PASS | 0 | 0.13 | root (sandbox root) |
| F28 | B | PASS | 0 | 0.06 | root + real xray binary |

PASS=28 FAIL=0 BLOCKED=0
