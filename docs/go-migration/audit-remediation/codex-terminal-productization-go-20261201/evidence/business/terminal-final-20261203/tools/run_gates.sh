#!/usr/bin/env bash
# One entry point for the Go and i18n gates on the test host.
set -uo pipefail
WORK=$HOME/xray-go-work
mkdir -p "$WORK/evidence/gates"
rc=0

echo "=== go gates ==="
docker run --rm -e HOME=/tmp \
    -v "$WORK/repo:/src" -v "$WORK/build:/out" \
    -v "$WORK/go_gates_inside.sh:/gates.sh:ro" \
    -w /src golang:1.27.4 bash /gates.sh 2>&1 | tee "$WORK/evidence/gates/go-gates.log"
rc=${PIPESTATUS[0]}

echo "=== i18n catalog ==="
docker run --rm -e HOME=/tmp \
    -v "$WORK/repo:/src" -v "$WORK/venv:/venv:ro" -w /src golang:1.27.4 \
    /venv/bin/python i18n/tools/translate_go.py --check 2>&1 | tee "$WORK/evidence/gates/i18n-check.log"
i18nrc=${PIPESTATUS[0]}
[[ "$i18nrc" -ne 0 ]] && rc=$i18nrc

echo "=== static user-message scan (informational, expected 411) ==="
docker run --rm -e HOME=/tmp \
    -v "$WORK/repo:/src" -v "$WORK/venv:/venv:ro" -w /src golang:1.27.4 \
    /venv/bin/python i18n/tools/check_go_user_messages.py >"$WORK/evidence/gates/i18n-user-message-gaps.log" 2>&1
echo "gapCount=$(wc -l <"$WORK/evidence/gates/i18n-user-message-gaps.log")"

echo "=== candidate ==="
sha256sum "$WORK/build/idleleo"
echo "gates rc=$rc"
exit "$rc"
