# Round22 scheduler renewal and rollback evidence

## Result

The final candidate binary `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665` was built on Ubuntu `.223` with Go 1.27.4, `CGO_ENABLED=0`, `GOARCH=amd64`, `-mod=vendor`, `-trimpath` and `-buildvcs=false`. The targeted `internal/acme`, `internal/schedule` and `internal/cli` Go packages passed.

The final disposable Ubuntu systemd Docker run completed **61 PASS / 0 FAIL** with Xray 26.11.9, Nginx and local Pebble. Pebble performed actual HTTP-01 validation. Runtime image IDs and the candidate/Xray hashes are recorded under `run3/logs/`.

The test covered:

- scheduled renewal from a 20-day certificate to a Pebble-issued certificate, with changed fingerprint and serial, a verified TLS handshake (`Verify return code: 0 (ok)`), and a live Xray client probe (HTTP 301, 167 bytes);
- an unnecessary renewal, which left the certificate and Xray start time unchanged;
- a Pebble-issued replacement followed by an injected first `systemctl reload nginx` failure, after Xray had restarted successfully with the new pair. The scheduler reported failure, `acme.Renew` restored the old certificate/key byte-for-byte, and the rollback callback reloaded the old pair into both services. Nginx's actual TLS fingerprint then matched the restored on-disk certificate. Xray stayed active and the client still returned HTTP 301 / 167 bytes;
- an unreachable CA, which retained the previous certificate and serial and wrote a durable alert;
- certificate cleanup from the Go menu, which removed the two unused Go-owned files and retained the live pair.

## Product change

Before the fix, `schedule.certRenewJob` called `acme.Renew` without a reload action and reloaded services only after the ACME package had committed the new pair. The first regression run reproduced the defect: the service reload failed and the replacement certificate remained on disk. That run ended `57 PASS / 1 FAIL` because the injected old-certificate case was placed before the “not due” check; the 20-day certificate was therefore due during that check. The complete log and ordering explanation are preserved in `attempt1-harness-ordering/`.

The fix gives the existing ACME renewal transaction an in-process reload callback. ACME keeps its existing pair snapshot, restores the previous certificate and key when Xray or Nginx rejects the reload, then invokes the callback again so a service that already loaded the replacement is returned to the restored pair. The Round22 regression test and final real Docker run both exercise this partial-reload failure path.

## Remaining D2-14 limitation

This proves the Go renewal executor and its failure rollback in an isolated container. It **does not** prove Bash cron handoff. Bridge still retains `ssl_update.sh`, and activation does not transfer the Bash `install_config.json.host` or its effective production ACME directory into the Go scheduler configuration. The Go default is staging. Removing the Bash writer before safely deriving and reviewing those settings could leave zero valid renewers or create competing writers. Keep D2-14 **PARTIAL**; no Bash cron was changed and no public CA or production domain was contacted.

## Files

- `run_round22.sh` and `phase_g_inside.sh`: Ubuntu Docker/Pebble runner and in-container acceptance flow.
- `source/`: Pebble config and PTY capturer used by the runner.
- `run3/logs/`: final build, test, toolchain, ACME, rollback, data-plane and summary logs.
- `run3/pty/` and `run3/frames/`: captured PTY transcript and default-font PNG reconstruction. The PNGs show the actual terminal state; they are menu frames, not mockups.
- `run2/`: retained first 58/0 run, before adding the Nginx partial-reload assertion.
- `attempt1-harness-ordering/`: preserved first-run harness failure and correction note.

Evidence redaction: the Ubuntu runner username in host-path strings was replaced with `<HOST_HOME>` before commit. This affects path text only; candidate/Xray digests, test outcomes, service names, and protocol results are unchanged. `SHA256SUMS` was regenerated after redaction. The PTY and text evidence was scanned for connection URI, UUID and private-key PEM patterns. Raw `share.json`, certificate/key material and Pebble's unredacted protocol log were not copied into this evidence package. Verify retained file integrity with `shasum -a 256 -c SHA256SUMS`.
