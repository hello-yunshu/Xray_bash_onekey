# Gate executor run

- product commit: `c1f76783f817581d439bc4c2b35e58788dcba9c2`
- idleleo sha256: `0e6b3755f6d3db155d7e7184af1e407847f10bde34dcbfe1a8dff5a5c722a96c`
- bash oracle: `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc` / install.sh `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`
- environment: PRETTY_NAME="Ubuntu 26.04.1 LTS"; systemd=running; euid=0
- generated: 2026-12-26T06:46:56.826499+00:00

| item | class | status | rc | s | requires |
|---|---|---|---|---|---|
| F01 | B | PASS | 0 | 20.4 | root + systemd + xray + curl + outbound loopback network |
| F02 | B | PASS | 0 | 1.33 | root + jq + real xray for -test |
| F03 | B | PASS | 0 | 2.22 | root + jq + real xray for -test |
| F04 | B | PASS | 0 | 1.82 | root + jq + real xray -test + nginx -t |
| F05 | B | PASS | 0 | 0.3 | root + nginx with stream module |
| F06 | B | PASS | 0 | 0.92 | root (marked sandbox root) |
| F07 | A | PASS | 0 | 0.56 | sandbox root only |
| F08 | A | PASS | 0 | 0.62 | sandbox root only (stub xray records argv) |
| F09 | A | PASS | 0 | 1.3 | sandbox root + nginx -t |
| F10 | A | PASS | 0 | 0.69 | sandbox root + nginx -t |
| F11 | B | PASS | 0 | 4.25 | root + systemd + journald |
| F12 | B | PASS | 0 | 7.91 | root + systemd helpers + openssl + in-process ACME v2 CA |
| F13 | A | PASS | 0 | 7.1 | sandbox root + loopback HTTP manifest |
| F14 | B | PASS | 0 | 1.85 | root + systemctl + openssl + loopback release origin |
| F15 | B | PASS | 0 | 19.32 | root + jq + setpriv + real xray StatsService |
| F16 | B | PASS | 0 | 0.87 | root + setpriv + loopback GeoData origin |
| F17 | B | PASS | 0 | 6.21 | root + real UDP DNS + iptables shims |
| F18 | A | PASS | 0 | 0.54 | sandbox root only |
| F19 | B | PASS | 0 | 0.64 | root (legacy roots) |
| F20 | B | PASS | 0 | 15.21 | root + real /etc/fail2ban + fail2ban-client |
| F21 | B | PASS | 0 | 9.44 | root + systemd + real xray |
| F22 | B | PASS | 0 | 0.78 | root + bash + jq + setpriv |
| F23 | A | PASS | 0 | 2.24 | sandbox root only (six .mo catalogs) |
| F24 | A | PASS | 0 | 1.42 | sandbox root only |
| F25 | B | PASS | 0 | 0.68 | root + setpriv (sandboxed /proc/sys files) |
| F26 | B | PASS | 0 | 0.23 | root (legacy root) |
| F27 | B | PASS | 0 | 0.5 | root (sandbox root) |
| F28 | B | PASS | 0 | 0.23 | root + real xray binary |

PASS=28 FAIL=0 BLOCKED=0
