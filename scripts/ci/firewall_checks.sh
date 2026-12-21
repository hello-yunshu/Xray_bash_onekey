#!/usr/bin/env bash
# Runs on an ephemeral GitHub ubuntu-24.04 runner as root.
# Verifies real nftables drop/cleanup plus the managed firewall transaction.
set -euo pipefail

idleleo=${1:?usage: firewall_checks.sh <idleleo-bin>}
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
idle() { "$idleleo" --root / --lang en --json "$@"; }
assert() { local d=$1; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d: $*" >&2; exit 1; fi; }
cleanup() {
    set +e
    nft delete table ip audit_verify >/dev/null 2>&1
    ip netns del av-client >/dev/null 2>&1
    ip link del av-host >/dev/null 2>&1
    if [ -n "${HTTP_PID:-}" ]; then kill "$HTTP_PID" >/dev/null 2>&1; fi
    idle net firewall revert >/dev/null 2>&1
}
trap cleanup EXIT

command -v nft >/dev/null
command -v iptables >/dev/null
command -v ip6tables >/dev/null
echo "iptables: $(iptables -V 2>&1)"
echo "nft: $(nft --version 2>&1)"

# ---------------------------------------------------------------------------
# 1. Explicit nftables rule: real packet drop from a test client namespace
#    and complete rule cleanup.
# ---------------------------------------------------------------------------
mkdir -p /tmp/av-www
printf 'nft-allow-ok\n' > /tmp/av-www/index.html
python3 -m http.server 18082 --bind 0.0.0.0 --directory /tmp/av-www >/tmp/av-http.log 2>&1 &
HTTP_PID=$!
ip netns add av-client
ip link add av-host type veth peer name av-client0
ip link set av-client0 netns av-client
ip addr add 198.51.100.1/24 dev av-host
ip link set av-host up
ip netns exec av-client ip addr add 198.51.100.88/24 dev av-client0
ip netns exec av-client ip link set av-client0 up
ip netns exec av-client ip link set lo up
sleep 0.5
ip netns exec av-client curl -fsS --max-time 3 http://198.51.100.1:18082/ | grep -q nft-allow-ok

nft add table ip audit_verify
nft 'add chain ip audit_verify input { type filter hook input priority 0; policy accept; }'
nft add rule ip audit_verify input ip saddr 198.51.100.88 tcp dport 18082 drop
nft list table ip audit_verify | grep -q '198.51.100.88'
if ip netns exec av-client curl -fsS --max-time 2 http://198.51.100.1:18082/ >/tmp/av-blocked.out 2>/tmp/av-blocked.err; then
    echo "FAIL nft rule did not drop the packet from 198.51.100.88" >&2
    exit 1
fi
echo "PASS nft drop rule blocked 198.51.100.88 -> 198.51.100.1:18082"
# Host-local traffic and another source still work (rule is targeted).
curl -fsS --max-time 3 http://127.0.0.1:18082/ | grep -q nft-allow-ok
ip netns exec av-client curl -fsS --max-time 3 --interface 198.51.100.88 http://198.51.100.1:18082/ >/dev/null 2>&1 && {
    echo "FAIL targeted check: should be blocked" >&2; exit 1; }
nft delete table ip audit_verify
! nft list table ip audit_verify >/dev/null 2>&1
ip netns exec av-client curl -fsS --max-time 3 http://198.51.100.1:18082/ | grep -q nft-allow-ok
echo "PASS nft table cleanup restored connectivity"
kill "$HTTP_PID" >/dev/null 2>&1 || true
HTTP_PID=""

# ---------------------------------------------------------------------------
# 2. Managed firewall transaction (iptables/ip6tables, persisted state).
# ---------------------------------------------------------------------------
idle net firewall revert >/dev/null 2>&1 || true
iptables-save > /tmp/av-iptables-baseline.txt
ip6tables-save > /tmp/av-ip6tables-baseline.txt

OUT=$(idle net firewall apply --tcp 18080 --family ipv4)
echo "$OUT"
python3 - "$OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("persisted") is True and d.get("rolledBack") is False, d
assert "iptables" in d.get("newFamilies", []), d
assert d.get("new", {}).get("tcp") == [18080], d
PY
assert "managed state persisted" test -f /etc/idleleo/managed_ports.json
assert "iptables INPUT rule present" bash -c "iptables -S INPUT | grep -q -- '--dport 18080'"
assert "iptables OUTPUT rule present" bash -c "iptables -S OUTPUT | grep -q -- '--sport 18080'"
STATUS=$(idle net firewall status)
echo "$STATUS"
python3 - "$STATUS" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("installed") is True, d
assert d.get("ports", {}).get("tcp") == [18080], d
checks = d.get("checks", [])
assert len(checks) >= 1, d
for c in checks:
    assert c.get("input") == "present" and c.get("output") == "present", c
PY

# Port reconciliation: add 18443, then remove 18080.
idle net firewall apply --tcp 18080,18443 --family ipv4 > /tmp/av-apply2.json
python3 - <<'PY'
import json
d = json.load(open('/tmp/av-apply2.json'))
assert d["old"]["tcp"] == [18080] and d["new"]["tcp"] == [18080, 18443], d
PY
assert "reconcile added 18443" bash -c "iptables -S INPUT | grep -q -- '--dport 18443'"
idle net firewall apply --tcp 18443 --family ipv4 > /tmp/av-apply3.json
python3 - <<'PY'
import json
d = json.load(open('/tmp/av-apply3.json'))
assert d["old"]["tcp"] == [18080, 18443] and d["new"]["tcp"] == [18443], d
PY
assert "reconcile removed 18080 INPUT" bash -c "! iptables -S INPUT | grep -q -- '--dport 18080'"
assert "reconcile removed 18080 OUTPUT" bash -c "! iptables -S OUTPUT | grep -q -- '--sport 18080'"
assert "reconcile kept 18443" bash -c "iptables -S INPUT | grep -q -- '--dport 18443'"

# Dual-stack family switch.
DUAL=$(idle net firewall apply --tcp 18080,18443 --family dual)
echo "$DUAL"
python3 - "$DUAL" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("persisted") is True, d
assert set(d.get("newFamilies", [])) == {"iptables", "ip6tables"}, d
PY
assert "ip6tables INPUT rule present" bash -c "ip6tables -S INPUT | grep -q -- '--dport 18080'"
assert "ip6tables OUTPUT rule present" bash -c "ip6tables -S OUTPUT | grep -q -- '--sport 18080'"
assert "family state persisted" grep -q ip6tables /etc/idleleo/managed_families.json
idle net firewall apply --tcp 18080 --family ipv4 > /tmp/av-apply4.json
assert "ip6tables rules removed on ipv4 switch" bash -c "! ip6tables -S INPUT | grep -q -- '--dport 18080'"
assert "ip6tables OUTPUT removed on ipv4 switch" bash -c "! ip6tables -S OUTPUT | grep -q -- '--sport 18080'"

# Full revert restores the pre-test ruleset and removes state.
idle net firewall revert > /tmp/av-revert.json
cat /tmp/av-revert.json
python3 - <<'PY'
import json
d = json.load(open('/tmp/av-revert.json'))
assert d.get("persisted") is True, d
assert d.get("new", {}).get("tcp") == [], d
PY
assert "managed rules removed" bash -c "! iptables -S INPUT | grep -q -- '--dport 18080' && ! iptables -S OUTPUT | grep -q -- '--sport 18080'"
assert "managed state cleared" bash -c "python3 -c 'import json; d=json.load(open(\"/etc/idleleo/managed_ports.json\")); assert d[\"tcp\"]==[]'"
iptables-save > /tmp/av-iptables-after.txt
ip6tables-save > /tmp/av-ip6tables-after.txt
# Ignore counter lines when comparing; rule structure must match baseline.
normalize_rules() { grep -v '^#' "$1" | sed -E 's/\[[0-9]+:[0-9]+\]/[0:0]/g'; }
diff -u <(normalize_rules /tmp/av-iptables-baseline.txt) <(normalize_rules /tmp/av-iptables-after.txt)
diff -u <(normalize_rules /tmp/av-ip6tables-baseline.txt) <(normalize_rules /tmp/av-ip6tables-after.txt)
echo "PASS managed firewall revert restored baseline ruleset"
echo "FIREWALL_CHECKS_OK"
