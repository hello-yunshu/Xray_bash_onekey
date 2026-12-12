# Round 21 · 2026-12-09 status

## Current result

Overall Goal remains **NO_GO / OPEN**. This round fixes three visual acceptance gaps found in the prior independent review and verifies their current candidate frames. It does not close certificate writer handoff, scheduled component update handoff, the forward update comparison, or the external terminal/translation blockers.

## Current visual candidate

- Candidate binary SHA-256: `aec51b7a3dccb16dac45923348f060b06a42581683a804f3cb066b11d523c24b`.
- Candidate is built from the current local worktree and is not yet a pushed commit.
- Targeted validation on Ubuntu `.223` using Go 1.27.4: `python3 i18n/tools/translate_go.py --check` validated 669 catalog messages; `go test ./internal/cli ./internal/i18n -count=1` passed; Linux binary build passed.
- Three real Docker PTY frames were recaptured on this candidate and independently reviewed: add-user input, explicit port-link reveal, and failed port change with unverified recovery. The review covers these three frames only, not a new 18-screen sweep.
- After the failed port change, Xray remained active and the config/listener stayed at 443. The evidence does not claim a post-failure client data-plane probe.
- CJK PNGs were re-rendered using the host's default `fontconfig` monospace selection and per-character fallback. No font was installed and the Go program does not select or require one. Independent QA confirmed the default-fallback Chinese and language pages are readable. The renderer retains generic `PTY_RENDER_FONT` and DejaVu/default-font fallbacks if fontconfig has no match; none is a CJK-specific product dependency. The terminal's Persian bidi, Windows/PuTTY and mobile SSH limits remain open.
- Evidence, hashes, runtime boundary and redaction result are in [visual follow-up evidence](evidence/pty/candidate-33be8a0-20261208-matrix/actual-matrix/visual-followup-20261209/README.md).
- File hashes and roles for this round are in [Round 21 evidence index](evidence-index-round21-20261209.json) and [acceptance ledger](acceptance-ledger-round21-20261209.md).

## Visual review delta

The prior 18-screen review was **PARTIAL**. The three concrete gaps it identified are now closed for the current candidate:

1. `add-user` now has a separate actual input-page frame; capture stopped before a username was submitted.
2. `port-preview` now has an actual S-expanded frame. Credential links were redacted in memory before any image or text artifact was written.
3. `result-error` now says recovery verification is pending and instructs the operator to stop and check state. It does not claim rollback succeeded.

The opened-links page also now warns that credentials are visible and the screen must not be shared. This corrected the stale “links are hidden” hint on that page. The prior user acceptance was for an earlier candidate; this round does not claim a new whole-candidate owner sign-off.

## Remaining acceptance work

| Workstream | Status | Remaining evidence/action |
|---|---|---|
| D2-14 certificate/legacy bridge | PARTIAL | In the same Bash-owned root, run Go renewal handoff, prove failed renewal retains the old cert, and complete reversible removal of the Bash SSL cron writer. The Go-owned orphan deletion is already covered by Round 21 evidence. |
| D2-07 scheduled component updates | BLOCKED / OPEN | Scheduler still updates the manager only. Wire the signed Xray/Nginx component updater with ownership/opt-in gates, cadence and retry behavior, then prove reversible Bash cron handoff and rollback in a disposable root. |
| D2-13 forward component update | PARTIAL | No newer official Xray artifact is available in the audited upstream state. NGINX stable 1.30.8 is a possible mechanics-only test but has not been built/applied; a temporary manifest key cannot prove production signing trust. |
| Full 18-screen review and owner acceptance | OPEN | Reconcile the new frame results with the complete 18-screen table and record final owner acceptance on the final candidate. Independent QA reviewed the five targeted replacement/default-fallback frames, not the full 18 again. Persian bidi remains a terminal-capability limitation. |
| Candidate CI and delivery | OPEN | Commit only intended files, push the authorized development branch, run and record CI for the new commit, then update the canonical ledger/index/report. Current branch is ahead by two commits before this uncommitted round; no new CI result exists for this candidate. |
| External environment items | BLOCKED / OPEN | Online Actions translation credentials are unavailable; Windows/PuTTY and mobile SSH were not tested; no native bidi terminal was available. Preserve these as environment limits rather than claiming coverage. |

No mainline merge, tag, release, or production VPS operation occurred.
