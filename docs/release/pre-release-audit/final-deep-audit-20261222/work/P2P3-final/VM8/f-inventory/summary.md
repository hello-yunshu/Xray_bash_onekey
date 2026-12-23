# Gate executor run

- product commit: `4be66828eced67b47cfac8ca1037d09e042b9f95`
- idleleo sha256: `2cb4efa8e41f4b4c3613541e0f137a246fcc534b4a86c92913372432541ac1ad`
- bash oracle: `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` / install.sh `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- environment: PRETTY_NAME="Ubuntu 24.04.5 LTS"; systemd=running; euid=0
- generated: 2026-12-23T17:14:59.996358+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 13.48 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 0.34 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 0.52 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 0.62 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 0.09 | root + nginx with stream module |
| F06 | B | PASS | 0 | 0.27 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 0.14 | sandbox root only |
| F08 | A | PASS | 0 | 0.17 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 0.59 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 0.27 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 0.46 | root + systemd + journald |
| F12 | B | PASS | 0 | 2.14 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 3.03 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 0.8 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 18.81 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 0.59 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 1.18 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 0.17 | sandbox root only |
| F19 | B | PASS | 0 | 0.18 | root (legacy roots) |
| F20 | B | PASS | 0 | 5.46 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 5.41 | root + systemd + real xray |
| F22 | B | PASS | 0 | 0.2 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 0.67 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 1.19 | sandbox root only |
| F25 | B | PASS | 0 | 0.17 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 0.07 | root (legacy root) |
| F27 | B | PASS | 0 | 0.14 | root (sandbox root) |
| F28 | B | PASS | 0 | 0.07 | root + real xray binary |

PASS=28 FAIL=0 BLOCKED=0
