# Round159 data plane: real VLESS client session after a public-port change

- Node: `EMULATED_SYSTEMD_HOST`, TLS + ws, Xray 26.11.9, managed Nginx on public port 8443
- Client: a second `xray` process inside the VM, SOCKS 127.0.0.1:1080 → `vless://…@127.0.0.1:8443?type=ws&security=tls&path=/ray/` with `pinnedPeerCertSha256` (26.11.9 removed `allowInsecure`)
- Origin: host-side HTTP server on `0.0.0.0:19000` that returns the observed peer/path/UA
- Public egress: host-side TCP relay on `0.0.0.0:19003` that CONNECTs to `ip-api.com:80` through the host proxy

## Steps and observed results

| Step | Command (abridged) | rc | Observed |
|---|---|---|---|
| public port 443 → 8443 (dry-run) | `idleleo --lang zh xray config edit --public-port 8443 --dry-run --json` | 0 | `changed=["public-port"]`, `disconnect=true`, share URI `…:8443…`, no write |
| public port apply | same `--yes --json` | 0 | `nginxUpdated=true nginxVerified=true`; `ss` shows `0.0.0.0:8443` and no `:443`; xray config SHA unchanged (`519c166d…`) because the public port lives in the Nginx front |
| client on new port | client config port 8443, then SOCKS request | 0 | `{"host":"10.0.2.2:19000","path":"/round159-tunnel-postport",…}` |
| public egress through tunnel | `curl --socks5-hostname … http://10.0.2.2:19003/json` | 0 | `{"country":"China","city":"Chaowai","query":"203.0.113.10"}` |
| host proxy egress (control) | `curl -x http://10.0.2.2:18082 http://ip-api.com/json` | 0 | `{"country":"China","city":"Beijing","query":"203.0.113.12"}` |
| old port 443 | client pointed back at 443 | 56 | `curl: (56) Recv failure: Connection reset by peer` |
| new port 8443 again | client restored | 0 | `{"host":"10.0.2.2:19000","path":"/new-port-8443",…}` |
| service stopped (product) | `idleleo --lang en service stop` | 0 | tunneled request rc **56** (reset) |
| service started (product) | `idleleo --lang en service start` | 0 | tunneled request rc **0**, `{"path":"/up-again",…}` |

Server-side Xray access log (verbatim, `server-xray-logs.txt`):

```
accepted tcp:10.0.2.2:19000 [VLESS-ws-in -> direct] email: me@hey.run
accepted tcp:10.0.2.2:19002 [VLESS-ws-in -> direct] email: me@hey.run
accepted tcp:10.0.2.2:19000 [VLESS-ws-in -> direct] email: me@hey.run
accepted tcp:127.0.0.1:10085 [api -> api]
```

The two egress IPs differ (`203.0.113.10` vs `203.0.113.12`) because the host proxy rotates exits; the client path and the server path are separately identified by the server access log, not by IP equality. This is evidence of connectivity and of the tunnel exit, **not** a public reachability guarantee for a real VPS.

## Test-only override and product-default behaviour

Xray 26.11.9 added a Freedom default safety policy: traffic from VLESS-family inbounds **blocks private and reserved targets** unless a `finalRules` allow rule exists. With the product-generated config unchanged, the tunnel to `10.0.2.2:19000` was blackholed:

```
[Warning] proxy/freedom: target blocked by a finalrule: tcp:10.0.2.2:19000, blackholing connection for 31s
```

so the data-plane run above temporarily added `outbounds[freedom].settings.finalRules=[{"action":"allow"}]`. The original bytes were restored afterwards; the final config SHA `edca8cc8…` matches metadata and `status` reports `drift=[]`. The default policy itself is recorded as an observation for operators who expect a proxy to reach LAN targets; it was not changed in product code.
