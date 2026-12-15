# Round21 command and return-code record

- Host: `.223` via `windows-ubuntu`; target image was already cached.
- Host runner: `bash ~/xray-go-work/bash-owned-cert-orphan-handoff-round21-20261207/replay/run_host.sh`.
- Disk gate: at least 2.5GB free required; recorded 3.4GB and PASS before Docker; 3.6GB after cleanup.
- Recovery build: network-disabled Docker using pinned Go 1.27.4 image; `go build -mod=vendor -trimpath -buildvcs=false -o /out/idleleo-recover ./cmd/idleleo-recover`; rc 0.
- Target runner: `inside_exit=0`.
- Go ACME issue command and exact arguments are preserved in `replay/run_inside.sh`; `go_cert_issue_exit=0`.
- Menu acceptance was performed via a real PTY: preview contained only `/etc/idleleo/cert/round21-orphan`, showed one removal and default No; driver sent `1` after second checks; output: `Certificate cleanup finished: removed 1 item(s), kept 4.`
- Active certificate hash diff rc 0; cron hash diff rc 0; post-delete HTTP/TLS and Xray-client probes were HTTP 200; services remained active.
- No renewal command, cron edit/removal, or public-CA interaction ran.
