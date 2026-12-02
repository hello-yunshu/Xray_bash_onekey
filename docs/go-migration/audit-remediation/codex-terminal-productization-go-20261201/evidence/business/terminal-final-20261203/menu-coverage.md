# 18-screen coverage · terminal-final-20261203

Every row is bound to candidate `68f06cdde2ca532eb2e813f861e66e564f78ae2e1edb08c4e4de569e7e6c38c1`,
built from commit `367474fe` with `CGO_ENABLED=0` (binary stamps `vcs.revision=367474fe`,
`vcs.modified=false`). `screens-text/` holds the pyte reconstruction of the raw PTY stream; `screens/`
holds the same screen as a PNG; `raw-pty/` holds the byte stream the candidate actually wrote.

A captured file proves that the candidate rendered the page. It does not prove the page is good; the
verdict column records only what the capture itself establishes.

| # | screen id | evidence | terminal | state shown | verdict |
|---|---|---|---|---|---|
| 1 | `home-healthy` | `screens-text/home-healthy-80x24.render.txt`, `screens/home-healthy-80x24.png` | 80×24 | installed node, real service state, real user count | captured, status and connection summary side by side |
| 2 | `home-narrow` | `screens-text/home-healthy-40x24.render.txt`, `screens/home-healthy-40x24.png` | 40×24 | same node, compact stacked card | captured, stays inside 40 columns |
| 3 | `home-new` | `screens-text/home-new-80x24.render.txt` | 80×24 | after a real uninstall, no managed install | captured, offers only I/R/M/D |
| 4 | `home-legacy` | `screens-text/home-legacy-80x24.render.txt` | 80×24 | real Bash fixture (`/usr/bin/idleleo`, `/etc/idleleo/install.sh`) | captured, read-only, no takeover |
| 5 | `home-fault` | `screens-text/home-fault-80x24.render.txt` | 80×24 | `systemctl stop xray`, real inactive state | captured, names the fault and offers diagnostics |
| 6 | `home-relay` | `screens-text/home-relay.render.txt`, `screens/home-relay.png`, plus `home-relay-40x24` and `home-relay-zh` | 80×24, 40×24 | real relay: Nginx active, listen 0.0.0.0:18443, target 127.0.0.1:19443, forwarding unverified | captured from the home page itself; users marked *Not applicable*; no local Xray or user count claimed |
| 7 | `users` | `screens-text/users-80x24.render.txt`, `screens-text/users-selected-80x24.render.txt` | 80×24 | one real user, then the selected state | captured, credentials hidden, selection visible |
| 8 | `add-user` | `screens-text/add-user-80x24.render.txt` | 80×24 | confirm page with target and inbound | captured, default is cancel |
| 9 | `remove-preview` | `screens-text/remove-preview-80x24.render.txt` | 80×24 | confirm page, other users unaffected | captured, default is cancel |
| 10 | `port-preview` | `screens-text/port-preview-80x24.render.txt` | 80×24 | direct topology 443 → 8443 | captured, names the restart impact |
| 11 | `result-ok` | `screens-text/install-proxy-reality.render.txt`, `screens-text/result-ok-80x24.render.txt` | 80×24 | real proxy install with `Service: active, enabled: enabled`; real committed port change | captured, headline is green only when the service is confirmed running |
| 12 | `result-error` | `screens-text/result-error-80x24.render.txt` | 80×24 | real rejection: port 9443 reserved | captured, names the real cause |
| 13 | `result-partial` | `screens-text/result-ok-80x24.render.txt` (`✓ Configuration committed.` + `! Client connection was not verified.`), `screens-text/install-relay.render.txt` (`✓ Relay node installed` + `Forwarding is not verified yet`) | 80×24 | committed configuration, unverified business result | captured; the page separates config from business result and does not default to green |
| 14 | `result-cancel` | `screens-text/result-cancel-80x24.render.txt` + `result-cancel-{zh,en,fr,fa,ru,ko}-80x24` | 80×24 | real cancel of uninstall | captured, states that nothing was written |
| 15 | `maintenance` | `screens-text/maintenance-80x24.render.txt` | 80×24 | maintenance group with five entries | captured |
| 16 | `language` | `screens-text/language-80x24.render.txt` | 80×24 | six languages, current marked | captured |
| 17 | `home-en` | `screens-text/home-en-80x24.render.txt` | 80×24 | installed node in English | captured |
| 18 | `home-ascii` | `screens-text/home-ascii-80x24.render.txt`, `screens/home-ascii-80x24.png` | 80×24 | `IDLELEO_ASCII=1` | captured, no non-ASCII glyphs, `\|` column separator |

Supporting captures that are not contract screens but back the rows above: `home-after-install`,
`home-{zh,fr,fa,ru,ko}-80x24`, `home-nocolor-80x24`, `relay-traffic-sample`, and the negative cases
`cancel-case`, `eof-case`, `control-add`, `preinstall`.

## Sizes and languages actually captured

- widths: 40, 80, 120 columns; heights: 24 and 40 rows.
- languages: zh, en, fr, fa, ru, ko (home in all six; cancel/result copy in all six).
- modes: colour, `NO_COLOR`, ASCII.
- Persian: the render proves code points, column alignment and that no row exceeds 80 columns. It does not
  prove visual right-to-left ordering - that is resolved by the terminal's bidi implementation, not by the
  candidate. The terminal used was `xterm-256color` at 80×24 through a Python PTY; no terminal-side bidi
  shaping was configured, so RTL visual order is **untested**.

## Two corrections to the first pass

1. `result-partial` was recorded as untested. It was already captured: the port-change result page renders
   `✓ Configuration committed.` beside `! Client connection was not verified.`, which is exactly the
   contract's "configuration success separated from business result, must not default to green". The first
   pass filed the capture under its flow name (`result-ok-80x24`) instead of mapping it to the contract id.
   The relay install result page is a second real instance of the same split.
2. `home-relay` was recorded as "covered by the relay run". The relay run captures the install flow, not the
   home page, so this round adds a dedicated `home-relay` capture at 80×24 and 40×24 plus a Chinese
   variant, with assertions that the page reports forwarding as unverified and does not claim a local Xray
   or a user count.

## Residual limits a reviewer should not read past

1. The proxy-flow variant of `result-partial` (install committed but `serviceActive` not `active`, rendered
   at `internal/cli/menu_install.go:291`) was not reproduced: the preflight refuses a busy port before the
   transaction starts, and forcing systemd to fail the unit would mean breaking the host rather than
   exercising the product. The branch is unit-covered but has no real capture.
2. The screen reconstruction tool is new (`pty_render.py`); the historical collector wrote raw bytes to a
   `.screen.log` that was never a screen. Renders from earlier rounds should not be trusted as screenshots.
