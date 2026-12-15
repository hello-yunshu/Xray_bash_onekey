# Real `result-ok` PTY and data-plane proof

This evidence closes the earlier 80×24 `result-ok` capture gap for candidate `33be8a004f07dd97084bae9fbba31b869fa561bf`.

## Run

- Host: authorized Ubuntu test machine; disposable Docker image `idleleo-e2e:24.04`, image ID recorded in `container-image-id.txt`.
- Candidate `idleleo` SHA-256: `dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780`.
- Xray SHA-256: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`.
- The test installed a disposable Reality/raw service on 443, then drove the actual Go menu using a real PTY. It changed the public listener to 8443 after explicit confirmation.
- The initial Reality client returned HTTP `301`, 167 bytes through 443. After the menu transaction, the script derived a new client from the newly generated share data inside the disposable container and received HTTP `301`, 167 bytes through 8443. The generated share URI and client config stayed inside the disposable container and were not exported.
- `inbound-port-after.txt`, `listeners-after.txt`, and `service-after.txt` verify port 8443 and the active Xray service. `container-removed.txt` confirms the disposable container was removed after capture. The success PTY capture contains `Public port changed successfully`, committed and validated status, and `Client request on the new port succeeded`.

## Visual artifacts

- `frames/result-ok-preview-en-80x24-r4.png`: actual confirmation preview.
- `frames/result-ok-en-80x24-r4.png`: actual success result page.
- PNGs were rendered from sanitized raw PTY captures with the established round-4 terminal renderer. The `.render.txt` files are the reconstructed 80×24 terminal cells.

## Failed setup attempts retained

The first run omitted the required `--domain` install argument and stopped before installation. The second run redirected the generated share JSON to the host instead of the disposable container and stopped before changing the port. Both logs are preserved under `attempts/`. The final corrected run is `run.log`; its exit code was 0.

The archived PTY files are credential-redacted before export. `SHA256SUMS` covers the files in this evidence folder except itself; verify with `sha256sum -c SHA256SUMS` from this directory.
