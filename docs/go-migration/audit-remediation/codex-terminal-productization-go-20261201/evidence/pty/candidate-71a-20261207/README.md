# Current-candidate menu PTY · 2026-12-07

## Binding

- Source commit: `71a11ed94966f59628dfca0ca6e568d45b654dac`.
- Fresh Ubuntu amd64 Go 1.27.4 Docker build: `../../business/go-gates-20261207/final-source-71a/build.sha256`; `idleleo` is `3be40117b6e16892661f094f62dd883c0743732d9c1b61540e6ed11bbc5ca07b`.
- Runtime: disposable project test container `idleleo-r4f`, real managed Xray state (active, Reality/raw, public port 8443, 3 configured users), TERM `xterm-256color`, actual Docker PTY, 40×24 and 80×24. No Xray, Nginx, certificate, metadata, or service state was changed by these captures.
- PNGs are terminal-cell reconstructions from the raw PTY transcripts, not physical monitor photographs or design mockups. The full transcripts and screen slices are kept beside them.

## Captured paths

- `home-en-40x24.png`: real home/status display in a narrow terminal.
- `maintenance-en-80x24.png`: maintenance navigation.
- `component-channel-en-80x24.png`: actual missing signed-component-channel state, with localized setup guidance and a Back action.
- `port-preview-en-80x24.png`: safe public-port preview `8443 → 8543`; the capture explicitly selected the default-No cancellation and did not apply the change.

An initial port probe entered `9443`, which the real Reality topology correctly rejected as reserved before confirmation. It is preserved as `public-port-preview-en-80x24.pty.log`; the corrected preview used `8543`. The Xray config and Go metadata SHA-256 values recorded in `menu-write-guard-before.sha256` and `menu-write-guard-after.sha256` match exactly; `menu-write-guard.diff` is empty.

The port result's Bash-owner handoff-specific guidance is **not** covered by this port preview. The container was Go-managed; do not use this capture to claim that Bash-owned port changes are enabled or that the write-ownership handoff passed.

## Reproduction

The helper `capture_live_menu.py` launches the current binary over `docker exec -it`, sets real PTY window sizes, follows menu navigation, captures raw terminal bytes and returns through the actual Back/Exit actions. All action inputs stop before confirmation or select default-No; config/metadata checks independently verify no write.
