# Attempt 3 · Nginx served-certificate assertion

This full isolated run reported `60 PASS / 1 FAIL`. The Pebble issuance succeeded, Xray successfully reloaded the new pair, the first Nginx reload was injected to fail, the old on-disk certificate/key pair was restored, the recovery reload was reported successful, Xray stayed active, and the client probe remained HTTP 301 / 167 bytes. The only failed assertion compared Nginx's immediately observed TLS fingerprint with the restored old file fingerprint.

The failure is preserved in `inside.log`, `runner-result.txt` and `schedule-reload-failure.json`. The next run adds a bounded wait for Nginx's graceful worker reload and logs the served and on-disk fingerprints separately. This attempt is not counted as a pass.

The retained text files were scanned for connection URIs, UUIDs and private-key PEM blocks; none were found. Raw share output and certificate/key contents were not copied.
