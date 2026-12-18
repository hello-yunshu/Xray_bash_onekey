# Independent visual QA: r8

Candidate: `1819ef654c5f50c4cf3b49f3ab27c70db661e859518c0563d22c329f4f7ca2ed`

Reviewer: independent read-only `visual_closeout` sub-agent. The reviewer did not edit code or approve the product on behalf of the owner.

## Passed scope

- Real PTY final frame `home-en-80x24`: healthy Xray marker is green while status text and metadata remain neutral; non-applicable Nginx is absent; navigation, shortcuts, and input prompt remain visible.
- Real PTY final frame `add-user-cancel-en-80x24`: task title/breadcrumb is retained; there is one no-write cancellation result and one return prompt; there is no confirmation action left on screen.
- For both frames, r8 final screen content and ANSI sequences are byte-for-byte equal to the independently checked r7 frames. r8 was rebuilt after restricting marker coloring to the leading status marker.

## Not covered / still open

- This review does not prove dual-service, relay, stopped-service/fault pages, or the full multi-language/terminal-size matrix for r8.
- The lower input row remains shorter than the status card. In wide layouts, a paired user/certificate summary may retain warning text while losing its warning color.
- The review is scoped visual QA only; final owner sign-off remains outstanding.
