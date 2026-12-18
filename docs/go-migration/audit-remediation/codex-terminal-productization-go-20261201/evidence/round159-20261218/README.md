# Round159 evidence — VM business closed loop (`EMULATED_SYSTEMD_HOST`)

Date 2026-12-18. Product code unchanged. Candidate `idleleo`
`5e93471574e4da1d80f959377864a6c766b69b36dbf5ab1159afd2e130822011`,
Xray-core `v26.11.9` `e87bce58…6a66d` (release zip `b651f7e1…5f82`, matches `.dgst`).

| Path | Content |
|---|---|
| `vm/boot-summary.md` | image SHA512 match, QEMU args, 35 s boot, guest/systemd facts, proxy path |
| `vm/baseline/installed-facts.txt` | installed TLS+ws node: status JSON, metadata, 443/10000 listeners, journal tail |
| `vm/install-tlsws-attempt1-fail.log` | failed install with `/tmp` certificate, Nginx `BIO_new_file` root cause, automatic rollback |
| `vm/signal/` | 4/4 SIGINT/Ctrl-C cases (zh/en × port/user), `sig_case.sh`, raw matrix, PTY rerun |
| `vm/service/` | start/stop/restart/reload, injected `ExecStartPre` failure, rate-limit recovery, rotation refusal + real `logrotate -d` dry-run |
| `vm/dataplane/` | public port 443→8443, VLESS client session, tunneled origin + egress IP, old-port reset, default finalrule block, restore |
| `vm/migration/` | engine `26.10.31 → 26.11.9` with `--keep-config`, Bash legacy install attempts (blocked), `bridge audit` on a Go root |
| `vm/stats/` | `service`/`update` identical six-language machine contract; real `stats` counters |

Boundaries: this is a TCG-emulated systemd host, not a real VPS. No public CA, no
public reachability, no owner acceptance, no production signature key. Overall
**NO_GO / OPEN, RELEASE_AUTHORIZED=NO**.
