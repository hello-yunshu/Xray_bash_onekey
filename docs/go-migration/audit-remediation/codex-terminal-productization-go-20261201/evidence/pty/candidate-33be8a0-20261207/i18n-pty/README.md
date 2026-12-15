# Candidate 33be8a0: six-language component-source menu PTY run

This folder contains real interactive PTY transcripts from the candidate binary in the disposable Docker environment described by `../run-manifest.json`.

## Result

The component-source configuration flow completed in Chinese, English, French, Persian, Russian, and Korean at 80×24. Each run entered Maintenance → Components → Configure source, supplied a reserved `.invalid` HTTPS URL, accepted the explicit confirmation, observed the localized saved result, and exited with code 0. The resulting channel file was mode `0640` in each language-specific disposable root.

These runs prove the interactive localized setup and save path. They do not prove a reachable update source, signature verification, component download, or update application. The six roots were separate from `/`; the active Xray/Nginx service root was not used for these writes.

## Files

- `summary.json`: six-language dimensions, exit codes, transcript sizes, and localized-result checks.
- `<lang>.pty.log`: unedited PTY byte transcript for each language.
- `<lang>.rc`: process exit status.
- `sandbox-readback.json`: separately recorded marker, file mode, and channel-file hashes after the PTY runs.
- `capture_ux33be8a0_i18n.py`: capture driver used on the Ubuntu host to drive the Docker PTYs.

Independent visual QA reviewed the English screens from the same candidate run and accepted this UI subset, while explicitly limiting its conclusion to the captured pages. See `../visual-qa-review.md`.
