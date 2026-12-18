# Attempt 1 · harness sequence correction

The first Round22 real Docker run successfully renewed through Pebble, verified TLS and the live Xray client, then injected a failed Xray restart and passed all six assertions for old certificate fingerprint, serial, pair hashes, service activity and client traffic.

The run ended `PASS=57 FAIL=1`. The sole failure was in the pre-existing “not due” check: the new reload-failure case had been inserted before that check and deliberately aged the certificate by 20 days. The check therefore observed a certificate inside the renewal window and correctly renewed it. This was a test ordering error, not a product pass. The complete run log is preserved in `inside.log`; the runner result is in `runner-result.txt`.

The sequence was corrected so the not-due assertion runs before deliberately aging the certificate for the injected reload-failure case. Attempt 2 is run separately and its result is not represented here.

Raw connection-link output and private keys were not copied into this attempt folder. `inside.log` was scanned for connection URI, UUID and PEM private-key patterns; none were present.
