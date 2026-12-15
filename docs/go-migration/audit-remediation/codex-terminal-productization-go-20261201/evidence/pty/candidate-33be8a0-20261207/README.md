# Candidate 33be8a004 PTY evidence

This folder binds the candidate binary, Docker image, PTY settings, captured output, and separate real-root/disposable-root scenarios. See `run-manifest.json` for the boundary and `visual-qa-review.md` for the independent review.

## Captured screens

- [Real service root, English home, 40×24](home-en-40x24.png)
- [Real service root, English maintenance, 80×24](maintenance-en-80x24.png)
- [Disposable root, English source input, 80×24](channel-input-en-80x24.png)
- [Disposable root, English default-No confirmation, 80×24](channel-confirm-en-80x24.png)
- [Disposable root, English saved result, 80×24](setup-en-80x24.png)
- Six-language source-configuration PTY transcripts: `i18n-pty/`.

PNG files are local reconstructions from actual Docker PTY byte transcripts; they are not physical terminal photographs. The home and maintenance captures use the actual container service root read-only. All source-configuration writes use separately marked `/tmp` roots and an `.invalid` URL, so they do not contact an update source.

The independent review accepts the captured UI subset while recording narrow-screen footer fragmentation and the intentionally limited scope. It does not grant 18-screen, signature/update, or overall Goal acceptance.

## Integrity and privacy

`SHA256SUMS` uses paths relative to this folder. It covers the candidate screenshots, PTY transcripts, run metadata, six-language capture driver, and review notes. The original remote absolute-path checksum file was replaced for local review because it did not cover this complete artifact set.

