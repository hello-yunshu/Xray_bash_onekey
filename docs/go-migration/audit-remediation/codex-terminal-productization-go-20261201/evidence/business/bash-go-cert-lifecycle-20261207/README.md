# D2-14 certificate lifecycle evidence · 2026-12-07

## Result

**PARTIAL.** This run adds actual Go and frozen-Bash lifecycle evidence on Ubuntu `.223` using disposable Docker/systemd nodes, Pebble, Xray 26.11.9, Nginx, PTY menus, and real clients. It proves Go issue/renewal, dry-run, not-due, and CA-failure retention in Phase G, and proves the frozen Bash certificate menu renews through `acme.sh --cron`, preserves the prior certificate on CA failure, and restores Xray. A pinned Xray client passed TLS → Nginx `/ws` (HTTP 101) → Xray VLESS → isolated HTTP origin (HTTP 200 / 70 bytes).

It does **not** close D2-14: the current Go menu still correctly presents the Bash ownership/migration gate on a Bash-owned root. We have not run the ordinary Go certificate cleanup menu after a real Go migration on the same managed root; no cleanup parity or upstream/client pin-rotation claim is made. Overall Goal stays **NO_GO / OPEN**.

## Frozen Bash and runtime provenance

- Frozen Bash commit: `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`.
- Frozen `install.sh` SHA-256: `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`.
- Replay source subset (`install.sh`, `scripts/`, `i18n/`, `config/`) SHA-256: see [`frozen-bash-seed.sha256`](frozen-bash-seed.sha256); tarball retained in this directory.
- Go product source commit: `edc263d4bdd40799cfea44ec098cb35b79abc14a`; source archive SHA-256: `4d080daa03cdb2cf04ad020a4a7bb44b6f91628cd49e36d9b1ea60d6a4b34d07`.
- Go build: pinned `golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`, linux/amd64, `CGO_ENABLED=0`, vendor mode, trimpath, VCS stamping disabled. `idleleo` SHA-256: `d31c469f2fdef976f7dbbd4c7fc20b2fb238836e063bed2af364fda651a447ac`; `idleleo-recover`: `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`.
- Xray `26.11.9` SHA-256: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`.
- Bash test container image ID: `sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a`. Container IDs and image/build logs are retained. No host service or production VPS was touched.
- `acme.sh` was cloned from upstream at commit `f68b60616c28b3146ae0daf2f8582c40cf641a44`.

## Bash menu renewal and CA failure

The frozen Bash menu was driven through Xray/TLS → certificate → status, then answered `y` at the real expired-certificate confirmation. For this disposable test only, the `.cer` mtime and acme.sh `Le_NextRenewTime` were moved into the due window and `NO_ARI=1` was set so the actual `--cron` path would run immediately. The ACME account and certificate were test-only.

- Initial certificate came from real acme.sh HTTP-01 against isolated Pebble. Pebble logs show it fetched the challenge from `node.local:5002`; the webroot was served inside the node container.
- Menu renewal changed the certificate SHA-256 fingerprint from `ECAC7BA2817778B5D6D85FC40FC25C8EE9C3624B3BF67B14A4E3CCF19ADF9F81` / serial `20E46C0A7551103D` to `B713B082EF679D0802F210A66342A3F9860B6100205AA8A5542B70B4D28547B3` / serial `18124535F6F9A603`. Nginx served the renewed certificate; strict `curl --cacert` was HTTP 200 with verification result 0 both before and after renewal.
- The Xray client pinned the renewed leaf certificate and used `/ws` through Nginx. The client returned HTTP 200 / 70 bytes from the isolated origin; Nginx recorded HTTP 101. Xray and Nginx config tests passed and both services were active.
- For the failure branch, the isolated ACME directory was changed to a closed loopback port, with the due marker set again. The real menu reported `acme.sh renewal failed`, retained the exact certificate and key hashes/serial, and restored Xray to active. Nginx stayed active. The 180-second capture window allowed acme.sh's ten 10-second retries to finish; the earlier 90-second interrupted capture is preserved under `attempts/observation-window-short/` and excluded.

Key evidence: [`bash/logs/`](bash/logs/), [`bash/pty/`](bash/pty/), rendered screens in [`bash/pty-rendered/`](bash/pty-rendered/), and [`pebble.log`](pebble.log). The PTY images are renderer reconstructions of actual menu sessions, not design references or physical terminal photographs.

## Go Phase G r16

The current Go source was freshly built on `.223` and the reusable real Phase G runner was executed in a new directory, without overwriting the historical Phase G run. The runner exited 0 with **33 PASS / 0 FAIL**. It performed a real Pebble HTTP-01 issuance/renewal, showed due on dry-run without writes, replaced certificate fingerprint and serial, restarted Xray, verified the new TLS leaf, confirmed a not-due run made no change, and confirmed an unreachable CA retained the previous cert/key and alerted while Xray remained active. A real client continued carrying traffic after renewal. Summary and raw logs are in [`go-r16/logs/`](go-r16/logs/); real PTY captures and rendered images are in [`go-r16/pty/`](go-r16/pty/) and [`go-r16/pty-rendered/`](go-r16/pty-rendered/).

This is stronger than the prior r15 status-only result but is still a Go-managed Phase G run, not evidence that Go can edit a Bash-owned system before migration.

## Failed harness attempts retained

The run preserves the fixture-only errors and supersession chain under `attempts/`: Pebble's configured challenge port was 5002 rather than the first Nginx-only port 80; restarting Pebble reset in-memory accounts; the first TLS probe trusted a stale local CA; a stale remote script mount was then synchronized; the Xray client first lacked an explicit test leaf pin/hostname mapping; and its fixture initially omitted the allow rule for the loopback test origin. The final harness fixes were rerun. The short failure capture is explicitly excluded because it terminated the menu before acme.sh recovery completed.

## Evidence integrity and cleanup

[`evidence-index.json`](evidence-index.json) covers all 118 files in this package (excluding the index itself), including raw PTY captures, logs, rendered frames, scripts, and the replay seed. Its redaction scan is clean. Captured browser User-Agent versions and fixture account email addresses were generalized; UUIDs, share URIs, Reality material, and host-home paths were redacted by the evidence-index builder. The two test containers and their dedicated Docker network were removed from `.223` after evidence pull; no persistent test service remains.

## Reproduction

The reviewed scripts are [`run_bash_lifecycle_inside.sh`](run_bash_lifecycle_inside.sh), [`run_bash_postrenew_checks_inside.sh`](run_bash_postrenew_checks_inside.sh), and [`pty_render_cjk.py`](pty_render_cjk.py). They expect the isolated `.223` fixtures described above; they do not target a host service. The r16 Go runner and its source are retained under `go-r16/` plus [`phase_g_inside.sh`](../terminal-round2-20261203/phase_g_inside.sh).
