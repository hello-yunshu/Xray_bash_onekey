# 18-screen coverage · terminal-final-20261203

Every row is bound to candidate `dd335f66…` built from source HEAD `b6d7a61e` + this round's uncommitted
change set. `screens-text/` holds the pyte reconstruction of the raw PTY stream; `screens/` holds the same
screen as a PNG; `raw-pty/` holds the byte stream the candidate actually wrote.

A captured file proves that the candidate rendered the page. It does not prove the page is good; the
verdict column records only what the capture itself establishes.

| # | screen id | evidence | terminal | state shown | verdict |
|---|---|---|---|---|---|
| 1 | `home-healthy` | `screens-text/home-healthy-80x24.render.txt`, `screens/home-healthy-80x24.png` | 80×24 | installed node, real service state, real user count | captured, matches spec hierarchy |
| 2 | `home-narrow` | `screens-text/home-healthy-40x24.render.txt`, `screens/home-healthy-40x24.png` | 40×24 | same node, compact stacked card | captured, stays inside 40 columns |
| 3 | `home-new` | `screens-text/home-new-80x24.render.txt` | 80×24 | after a real uninstall, no managed install | captured, offers only I/R/M/D |
| 4 | `home-legacy` | `screens-text/home-legacy-80x24.render.txt` | 80×24 | real Bash fixture (`/usr/bin/idleleo`, `/etc/idleleo/install.sh`) | captured, read-only, no takeover |
| 5 | `home-fault` | `screens-text/home-fault-80x24.render.txt` | 80×24 | `systemctl stop xray`, real inactive state | captured, names the fault and offers diagnostics |
| 6 | `home-relay` | `screens-text/install-relay.render.txt` (final screen), `evidence/business/terminal-final-20261203` relay run | 80×24 | real relay install, listen 0.0.0.0:18443 | captured, users marked not applicable |
| 7 | `users` | `screens-text/users-80x24.render.txt`, `screens-text/users-selected-80x24.render.txt` | 80×24 | one real user, then the selected state | captured, credentials hidden, selection visible |
| 8 | `add-user` | `screens-text/add-user-80x24.render.txt` | 80×24 | confirm page with target and inbound | captured, default is cancel |
| 9 | `remove-preview` | `screens-text/remove-preview-80x24.render.txt` | 80×24 | confirm page, other users unaffected | captured, default is cancel |
| 10 | `port-preview` | `screens-text/port-preview-80x24.render.txt` | 80×24 | direct topology 443 → 8443 | captured, names the restart impact |
| 11 | `result-ok` | `screens-text/result-ok-80x24.render.txt` | 80×24 | real committed port change 443 → 8443 | captured, config committed / client unverified |
| 12 | `result-error` | `screens-text/result-error-80x24.render.txt` | 80×24 | real rejection: port 9443 reserved | captured, names the real cause |
| 13 | `result-partial` | none | – | – | **untested**: no deterministic way to reach a commit-with-unverified-client partial state in this harness without fabricating the service result |
| 14 | `result-cancel` | `screens-text/result-cancel-80x24.render.txt` + six language variants | 80×24 | real cancel of uninstall | captured, states that nothing was written |
| 15 | `maintenance` | `screens-text/maintenance-80x24.render.txt` | 80×24 | maintenance group with five entries | captured |
| 16 | `language` | `screens-text/language-80x24.render.txt` | 80×24 | six languages, current marked | captured |
| 17 | `home-en` | `screens-text/home-en-80x24.render.txt` | 80×24 | installed node in English | captured |
| 18 | `home-ascii` | `screens-text/home-ascii-80x24.render.txt`, `screens/home-ascii-80x24.png` | 80×24 | `IDLELEO_ASCII=1` | captured, no non-ASCII glyphs, `\|` column separator |

## Sizes and languages actually captured

- widths: 40, 80, 120 columns; heights: 24 and 40 rows.
- languages: zh, en, fr, fa, ru, ko (home in all six; cancel/result copy in all six).
- modes: colour, `NO_COLOR`, ASCII.
- Persian: the render proves code points, column alignment and that no row exceeds 80 columns. It does not
  prove visual right-to-left ordering - that is resolved by the terminal's bidi implementation, not by the
  candidate. The terminal used was `xterm-256color` at 80×24 through a Python PTY; no terminal-side bidi
  shaping was configured, so RTL visual order is **untested**.

## Gaps a reviewer should not read past

1. `result-partial` is not captured.
2. `home-relay` evidence comes from the relay run, not from the 18-screen matrix, because the matrix root is
   a node install.
3. The screen reconstruction tool is new (`pty_render.py`); the historical collector wrote raw bytes to a
   `.screen.log` that was never a screen. Renders from earlier rounds should not be trusted as screenshots.
