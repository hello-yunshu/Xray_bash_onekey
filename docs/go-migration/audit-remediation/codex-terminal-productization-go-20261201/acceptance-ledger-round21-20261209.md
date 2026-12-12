# Round 21 acceptance ledger · 2026-12-09

| Contract area | Result | Basis / remaining limit |
|---|---|---|
| Current Go candidate build | PASS (targeted) | Go 1.27.4 Linux build; binary SHA-256 `aec51b7a3dccb16dac45923348f060b06a42581683a804f3cb066b11d523c24b`. Candidate is not yet committed/pushed. |
| Go catalog / six languages | PASS (offline check) | Existing translation pipeline `translate_go.py --check` validates 669 catalog messages, including the two new messages. This does not claim an online Actions translation run; credentials are unavailable. |
| Targeted menu regression | PASS | `go test ./internal/cli ./internal/i18n -count=1` on `.223`. |
| Add-user input page | PASS | Actual Docker PTY capture stops on the user-name prompt before any write; independent QA reviewed the 80×24 PNG. |
| Port preview reveal | PASS (sanitized frame) | Actual Docker PTY pressed `S`; only sanitized screen reconstruction is retained. Independent QA confirmed URI, UUID, Reality key and short ID are absent from retained frame/text. |
| Port failure recovery state | PASS (page semantics) | Actual failure with requested port 7000 occupied; page says recovery is pending verification. Xray remained active and config/listener remained on 443. No client probe was run after failure. |
| Default font behavior in evidence rendering | PASS (targeted) | Current PNGs use the host's `fontconfig` monospace default and per-character fallback; no font package was installed. Independent QA reviewed the Chinese home and language selection frames and found them readable. This renderer is evidence tooling, not a product font requirement. |
| Full 18-screen visual acceptance | PARTIAL | Three previously missing frames are closed for the current binary; CJK rendering is now readable in default-fallback frames. Independent QA reviewed five targeted frames, not the complete 18-screen matrix again. Persian bidi remains unsupported by the available terminal. |
| D2-14 certificate/legacy bridge | PARTIAL | Go-owned orphan deletion is evidenced on the Bash-owned root. Same-root renewal writer handoff, old-cert preservation on failure, and Bash SSL cron removal remain. |
| D2-07 scheduled update handoff | BLOCKED / OPEN | Component updater is not wired into the scheduler; explicit ownership/opt-in, cadence/retry semantics and reversible cron handoff are not proven. |
| D2-13 forward update | PARTIAL | No newer official Xray release is available in the audited upstream state. NGINX 1.30.8 mechanics-only positive apply has not been run; temporary signing cannot establish production signing trust. |
| CI for current candidate | OPEN | No workflow result for uncommitted candidate `aec51b7a…`. |
| Branch push | OPEN | Current worktree is uncommitted; branch remains two commits ahead of its remote tracking ref before this round. |
| Overall Goal | **NO_GO / OPEN** | Certificate handoff, scheduled updater handoff, forward update comparison, complete delivery gate and external coverage remain open. |

Independent visual follow-up evidence: [Round 21 evidence README](evidence/pty/candidate-33be8a0-20261208-matrix/actual-matrix/visual-followup-20261209/README.md). Overall status narrative: [Round 21 report](report-round21-20261209.md).
