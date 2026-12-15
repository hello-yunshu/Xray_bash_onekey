# Real Chinese home-narrow capture

- Candidate: `33be8a004f07dd97084bae9fbba31b869fa561bf`; binary SHA-256 `dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780`.
- Runtime: disposable `idleleo-e2e:24.04` container. A real Xray Reality/raw service was installed on port 443 before the 40×24 Chinese PTY capture.
- The screen reports the live Xray service, protocol, port, one generated user, and certificate applicability. The stable seven menu numbers, help/language actions, and input prompt all fit without clipping.
- `frames/home-narrow-zh-40x24-r4.png` is reconstructed from the sanitized actual PTY stream using the round-4 renderer. The raw transcript is sanitized before it is exported.
- The service was active; the disposable container was removed after capture. Container/image IDs and command outputs are in `evidence/`.
- Verify the evidence checksums with `sha256sum -c SHA256SUMS` from this directory.
