#!/usr/bin/env bash
# Runs on an ephemeral GitHub ubuntu-24.04 runner as root.
# Verifies BBR switch, sysctl persistence replay, rollback and safety guard.
set -euo pipefail

idleleo=${1:?usage: bbr_checks.sh <idleleo-bin>}
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
idle() { "$idleleo" --root / --lang en --json "$@"; }
assert() { local d=$1; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d: $*" >&2; exit 1; fi; }

modprobe tcp_bbr 2>/dev/null || true
assert "kernel offers bbr" grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control
modprobe sch_fq 2>/dev/null || true
command -v sysctl >/dev/null

BASE_CC=$(cat /proc/sys/net/ipv4/tcp_congestion_control)
BASE_QDISC=$(cat /proc/sys/net/core/default_qdisc)
echo "baseline: cc=$BASE_CC qdisc=$BASE_QDISC"
sysctl -qw net.ipv4.tcp_congestion_control=cubic
sysctl -qw net.core.default_qdisc=fq_codel

STATUS=$(idle tcp status)
echo "$STATUS"
python3 - "$STATUS" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("supported") is True, d
assert "bbr" in d.get("availableCongestion", []), d
PY
PLAN=$(idle tcp plan --profile bbr-fq)
echo "$PLAN"
python3 - "$PLAN" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("profile") == "bbr-fq" and d.get("supported") is True, d
assert d.get("kernelSupportsBbr") is True, d
PY

# Confirmation guard: non-TTY without --confirm must refuse and do nothing.
if idle tcp apply --profile bbr-fq >/tmp/bbr-noconfirm.out 2>/tmp/bbr-noconfirm.err; then
    echo "FAIL tcp apply succeeded without --confirm" >&2
    exit 1
fi
[ "$(cat /proc/sys/net/ipv4/tcp_congestion_control)" = "cubic" ]
echo "PASS tcp apply refuses without --confirm"

APPLY=$(idle tcp apply --profile bbr-fq --confirm)
echo "$APPLY"
python3 - "$APPLY" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("profile") == "bbr-fq" and d.get("changed") is True, d
applied = {c["key"]: (c["old"], c["new"]) for c in d.get("applied", [])}
assert applied.get("net.ipv4.tcp_congestion_control", (None, None))[1] == "bbr", applied
assert applied.get("net.core.default_qdisc", (None, None))[1] == "fq", applied
assert d.get("filePath", "").startswith("/etc/sysctl.d/"), d
PY
assert "runtime tcp_congestion_control=bbr" bash -c '[ "$(cat /proc/sys/net/ipv4/tcp_congestion_control)" = bbr ]'
assert "runtime default_qdisc=fq" bash -c '[ "$(cat /proc/sys/net/core/default_qdisc)" = fq ]'
MANAGED_FILE=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["filePath"])' <<<"$APPLY")
assert "managed sysctl file exists" test -f "$MANAGED_FILE"
grep -Eq '^net\.ipv4\.tcp_congestion_control[[:space:]]*=[[:space:]]*bbr$' "$MANAGED_FILE"
grep -Eq '^net\.core\.default_qdisc[[:space:]]*=[[:space:]]*fq$' "$MANAGED_FILE"
STATUS2=$(idle tcp status)
python3 - "$STATUS2" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["current"]["net.ipv4.tcp_congestion_control"] == "bbr", d["current"]
assert d["current"]["net.core.default_qdisc"] == "fq", d["current"]
assert d.get("state") and not d["state"].get("pending"), d.get("state")
PY
echo "PASS status reports current bbr/fq and applied state"
echo "PASS BBR switch applied"

# Persistence: reset runtime values, then replay the managed sysctl file just
# like systemd-sysctl does on boot; both values must return.
sysctl -qw net.ipv4.tcp_congestion_control=cubic
sysctl -qw net.core.default_qdisc=fq_codel
sysctl -qp "$MANAGED_FILE"
assert "persisted file restored bbr on boot replay" bash -c '[ "$(cat /proc/sys/net/ipv4/tcp_congestion_control)" = bbr ]'
assert "persisted file restored fq on boot replay" bash -c '[ "$(cat /proc/sys/net/core/default_qdisc)" = fq ]'
echo "PASS BBR persistence replay"

ROLLBACK=$(idle tcp rollback)
echo "$ROLLBACK"
python3 - "$ROLLBACK" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("changed") is True, d
applied = {c["key"]: c["new"] for c in d.get("applied", [])}
assert applied.get("net.ipv4.tcp_congestion_control") == "cubic", applied
assert applied.get("net.core.default_qdisc") == "fq_codel", applied
PY
assert "runtime rollback restored cubic" bash -c '[ "$(cat /proc/sys/net/ipv4/tcp_congestion_control)" = cubic ]'
assert "runtime rollback restored fq_codel" bash -c '[ "$(cat /proc/sys/net/core/default_qdisc)" = fq_codel ]'
assert "managed sysctl file removed after rollback" test ! -e "$MANAGED_FILE"
AFTER=$(idle tcp status)
python3 - "$AFTER" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["current"]["net.ipv4.tcp_congestion_control"] == "cubic", d["current"]
assert d["current"]["net.core.default_qdisc"] == "fq_codel", d["current"]
assert not d.get("managedFile", {}).get("exists"), d.get("managedFile")
PY
echo "PASS BBR rollback"

# Second rollback is an idempotent no-op.
idle tcp rollback >/tmp/bbr-rollback2.json
python3 -c 'import json; d=json.load(open("/tmp/bbr-rollback2.json")); assert d.get("changed") is False or d.get("noop") is True, d'
echo "PASS rollback idempotent"
echo "ALL_BBR_CHECKS_PASSED"
