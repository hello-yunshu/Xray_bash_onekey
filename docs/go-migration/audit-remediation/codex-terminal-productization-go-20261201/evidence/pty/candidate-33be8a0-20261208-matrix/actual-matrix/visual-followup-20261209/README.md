# Visual and recovery follow-up · 2026-12-09

This is a targeted follow-up to the independent 18-screen review. It closes the three evidence/product gaps called out there without rerunning the unrelated screen matrix.

## Candidate and environment

- Go candidate binary SHA-256: `aec51b7a3dccb16dac45923348f060b06a42581683a804f3cb066b11d523c24b`.
- Xray SHA-256: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`.
- Runtime: disposable `idleleo-e2e:24.04` privileged Docker container on Ubuntu `.223`; exact image ID and container ID are recorded here.
- The container was removed after the run. No production host was touched.

## Captures

- `frames/add-user-input.pty.png` is the actual 80×24 input page. The capture stopped before a name was entered, so it did not write the user config.
- `frames/port-preview-expanded-sanitized.png` is the real 80×24 page after pressing `S`. The old/new connection links were held in memory and redacted before rendering; no raw expanded-link transcript was written. The pre-redaction transcript and isolated-frame hashes are recorded in `port-preview-capture.json`.
- `frames/result-error-recovery.pty.png` is a real failed port change. The requested port was occupied inside the disposable container. The result states that rollback was requested but unverified and that recovery status must be checked before continuing. Afterward Xray remained active and the config still named port 443. This run did not claim client data-plane verification after failure.

The final result page wording now has six catalog translations. When a rollback or recovery outcome is unverified, it explicitly labels recovery verification as pending. The expanded link page now warns that credentials are visible in the terminal and the screen must not be shared; the previous “links are hidden” hint appeared there incorrectly.

The PTY image renderer asks the host fontconfig for its normal `monospace` font and per-character fallback. No font package was installed for this run, and the Go program neither selects nor requires a font. The two `frames/cjk/*-default-fallback.png` images use that default system fallback so the captured Chinese and language names remain readable.

## Evidence handling

PTY captures that do not contain credentials are retained under `pty/`. The expanded-link screen is represented by a sanitized terminal reconstruction and PNG only; connection URIs, UUIDs, Reality public keys and short IDs are absent from the retained artifacts. `SHA256SUMS` covers this folder except itself.
