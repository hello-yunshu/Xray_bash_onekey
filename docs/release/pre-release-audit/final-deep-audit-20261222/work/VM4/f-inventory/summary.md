# Gate executor run

- product commit: `58a6b01fbedf5c6622a74038adde600e22f9c57c`
- idleleo sha256: `89cf76c0f3f8f8717318c725ebd5d4bd9ae368a98af80470b342de32a762f234`
- bash oracle: `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` / install.sh `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- environment: PRETTY_NAME="Ubuntu 24.04.5 LTS"; systemd=running; euid=0
- generated: 2026-12-23T12:29:34.672478+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 13.47 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 0.31 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 0.46 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 0.59 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 0.09 | root + nginx with stream module |
| F06 | B | PASS | 0 | 0.24 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 0.15 | sandbox root only |
| F08 | A | PASS | 0 | 0.15 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 0.36 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 0.27 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 0.44 | root + systemd + journald |
| F12 | B | PASS | 0 | 2.03 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 6.11 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 0.81 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 18.83 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 0.58 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 1.13 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 0.12 | sandbox root only |
| F19 | B | PASS | 0 | 0.14 | root (legacy roots) |
| F20 | B | PASS | 0 | 4.18 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | FAIL | 1 | 5.15 | root + systemd + real xray |
| F22 | B | FAIL | 1 | 0.24 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 0.62 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 1.14 | sandbox root only |
| F25 | B | PASS | 0 | 0.16 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 0.05 | root (legacy root) |
| F27 | B | PASS | 0 | 0.1 | root (sandbox root) |
| F28 | B | PASS | 0 | 0.06 | root + real xray binary |

PASS=26 FAIL=2 BLOCKED=0
