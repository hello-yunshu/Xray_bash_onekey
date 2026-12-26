# Gate executor run

- product commit: `3047db05d73320edc38f1852d74ed1f41563ead3`
- idleleo sha256: `2bfb6ad8cce4c6861a1acab2e49b03fc9388d9948cd420fa1429940c5b3aaef0`
- bash oracle: `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` / install.sh `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- environment: PRETTY_NAME="Ubuntu 26.04.1 LTS"; systemd=running; euid=0
- generated: 2026-12-25T13:38:17.399425+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 21.67 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 1.69 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 2.91 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 2.47 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 0.37 | root + nginx with stream module |
| F06 | B | PASS | 0 | 1.28 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 0.76 | sandbox root only |
| F08 | A | PASS | 0 | 0.86 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 1.52 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 0.73 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 5.04 | root + systemd + journald |
| F12 | B | PASS | 0 | 8.84 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 4.67 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 1.83 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 19.32 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 0.88 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 5.86 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 0.61 | sandbox root only |
| F19 | B | PASS | 0 | 0.64 | root (legacy roots) |
| F20 | B | PASS | 0 | 14.88 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 9.91 | root + systemd + real xray |
| F22 | B | PASS | 0 | 0.81 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 2.21 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 1.43 | sandbox root only |
| F25 | B | PASS | 0 | 0.77 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 0.21 | root (legacy root) |
| F27 | B | PASS | 0 | 0.44 | root (sandbox root) |
| F28 | B | PASS | 0 | 0.22 | root + real xray binary |

PASS=28 FAIL=0 BLOCKED=0
