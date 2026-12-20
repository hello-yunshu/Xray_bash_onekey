#!/usr/bin/env bash
# Runs on an ephemeral GitHub ubuntu-24.04 runner as root with the fail2ban
# package installed (the Go manager deliberately never installs packages).
# Verifies real log-driven banning, real packet interception via a veth
# namespace, runtime unban, incremental policy, trust list, status and
# uninstall cleanup.
set -euo pipefail

idleleo=${1:?usage: fail2ban_checks.sh <idleleo-bin>}
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
idle() { "$idleleo" --root / --lang en --json "$@"; }
assert() { local d=$1; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d: $*" >&2; exit 1; fi; }

cleanup() {
    set +e
    fail2ban-client set nginx-no-host unbanip 198.51.100.88 >/dev/null 2>&1
    fail2ban-client set nginx-no-host unbanip 198.51.100.89 >/dev/null 2>&1
    idle fail2ban uninstall >/dev/null 2>&1
    if [ -n "${HTTP_PID:-}" ]; then kill "$HTTP_PID" >/dev/null 2>&1; fi
    ip netns del f2b-client >/dev/null 2>&1
    ip link del f2b-host >/dev/null 2>&1
}
trap cleanup EXIT

mkdir -p /usr/local/nginx/logs
: > /usr/local/nginx/logs/access.log
: > /usr/local/nginx/logs/error.log
: > /usr/local/nginx/logs/sni_error.log
: > /usr/local/nginx/logs/tls_error.log
systemctl stop fail2ban >/dev/null 2>&1 || true
systemctl enable --now fail2ban

# S05: install writes the nginx jail set and restarts fail2ban.
INSTALL=$(idle fail2ban install)
echo "$INSTALL"
python3 - "$INSTALL" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
jails = {j["name"]: j for j in d["jails"]}
for name in ("nginx-badbots", "nginx-botsearch", "nginx-no-host", "nginx-tls-error"):
    assert jails.get(name, {}).get("written") is True, (name, jails.get(name))
assert d.get("serviceRestarted") is True, d
PY
assert "nginx-badbots jail file" test -f /etc/fail2ban/jail.d/nginx-badbots.local
assert "nginx-no-host jail file" test -f /etc/fail2ban/jail.d/nginx-no-host.local
assert "nginx-no-host custom filter" test -f /etc/fail2ban/filter.d/nginx-no-host.conf
assert "nginx-tls-error custom filter" test -f /etc/fail2ban/filter.d/nginx-tls-error.conf
assert "fail2ban.service active" bash -c '[ "$(systemctl is-active fail2ban)" = active ]'
assert "fail2ban.service enabled" bash -c '[ "$(systemctl is-enabled fail2ban)" = enabled ]'
assert "fail2ban config validates" fail2ban-client -t

# S06: incremental ban policy is persisted and parsed by fail2ban.
assert "incremental policy file" test -f /etc/fail2ban/jail.d/zzz-idleleo-incremental.local
grep -q '^bantime.increment = true$' /etc/fail2ban/jail.d/zzz-idleleo-incremental.local
grep -q '^bantime.multipliers = 1 2 4 8 16 32 64$' /etc/fail2ban/jail.d/zzz-idleleo-incremental.local
assert "nginx-no-host base bantime kept" fail2ban-client get nginx-no-host bantime

# Network fixture: client namespace reaches host HTTP service through veth.
mkdir -p /tmp/f2b-www
printf 'f2b-allow-ok\n' > /tmp/f2b-www/index.html
python3 -m http.server 80 --bind 0.0.0.0 --directory /tmp/f2b-www >/tmp/f2b-http.log 2>&1 &
HTTP_PID=$!
ip netns add f2b-client
ip link add f2b-host type veth peer name f2b-client0
ip link set f2b-client0 netns f2b-client
ip addr add 198.51.100.1/24 dev f2b-host
ip link set f2b-host up
ip netns exec f2b-client ip addr add 198.51.100.88/24 dev f2b-client0
ip netns exec f2b-client ip addr add 198.51.100.89/24 dev f2b-client0
ip netns exec f2b-client ip link set f2b-client0 up
ip netns exec f2b-client ip link set lo up
sleep 0.5
ip netns exec f2b-client curl -fsS --max-time 3 --interface 198.51.100.88 http://198.51.100.1/ | grep -q f2b-allow-ok
ip netns exec f2b-client curl -fsS --max-time 3 --interface 198.51.100.89 http://198.51.100.1/ | grep -q f2b-allow-ok
echo "PASS baseline client traffic reaches host:80"

# S09: append matching sni_error log lines; fail2ban must detect and really ban.
sleep 1
NOW_TS=$(LC_ALL=C date -u +'%d/%b/%Y:%H:%M:%S +0000')
for i in 1 2 3 4 5 6; do
    printf '198.51.100.88 [%s] "evil.example" TLSv1.3 1\n' "$NOW_TS" >> /usr/local/nginx/logs/sni_error.log
done
BANNED=0
for i in $(seq 1 40); do
    if fail2ban-client status nginx-no-host 2>/dev/null | grep -q '198.51.100.88'; then
        BANNED=1
        break
    fi
    sleep 1
done
if [ "$BANNED" != "1" ]; then
    echo "FAIL fail2ban did not ban 198.51.100.88 from the real log lines" >&2
    fail2ban-client status nginx-no-host || true
    tail -50 /var/log/fail2ban.log 2>/dev/null || true
    exit 1
fi
echo "PASS fail2ban auto-banned 198.51.100.88 from sni_error.log"
assert "f2b netfilter chain exists" bash -c "iptables -S | grep -qi 'f2b' || nft list ruleset | grep -qi 'f2b'"
# Banned source must be intercepted while another source still works.
if ip netns exec f2b-client curl -fsS --max-time 2 --interface 198.51.100.88 http://198.51.100.1/ >/tmp/f2b-blocked.out 2>/tmp/f2b-blocked.err; then
    echo "FAIL banned source 198.51.100.88 was not blocked" >&2
    exit 1
fi
echo "PASS real packet interception for banned 198.51.100.88"
ip netns exec f2b-client curl -fsS --max-time 3 --interface 198.51.100.89 http://198.51.100.1/ | grep -q f2b-allow-ok
curl -fsS --max-time 3 http://127.0.0.1/ | grep -q f2b-allow-ok
echo "PASS non-banned sources still reach the service"

BANNED_REPORT=$(idle fail2ban banned --jail nginx-no-host)
echo "$BANNED_REPORT"
python3 - "$BANNED_REPORT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
j = [x for x in d["jails"] if x["name"] == "nginx-no-host"][0]
assert "198.51.100.88" in j["bannedIPs"], j
PY
UNBAN=$(idle fail2ban unban --jail nginx-no-host --ip 198.51.100.88)
echo "$UNBAN"
python3 - "$UNBAN" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["wasBanned"] is True and d["unbanned"] is True, d
assert "198.51.100.88" not in d["remainingIPs"], d
PY
sleep 1
ip netns exec f2b-client curl -fsS --max-time 3 --interface 198.51.100.88 http://198.51.100.1/ | grep -q f2b-allow-ok
echo "PASS unban cleared the ban and restored connectivity"

# S10: trust add/del persists ignoreip and updates the live jail.
TRUST_ADD=$(idle fail2ban trust add --jail nginx-no-host --ip 203.0.113.9)
echo "$TRUST_ADD"
python3 - "$TRUST_ADD" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["applied"] is True and d["persisted"] is True and d["file"], d
PY
grep -q '203.0.113.9' /etc/fail2ban/jail.d/zzz-idleleo-trust.local
fail2ban-client get nginx-no-host ignoreip | grep -q '203.0.113.9'
echo "PASS trust add persisted and is live in fail2ban"
TRUST_DEL=$(idle fail2ban trust del --jail nginx-no-host --ip 203.0.113.9)
echo "$TRUST_DEL"
python3 - "$TRUST_DEL" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["applied"] is True and d["persisted"] is True, d
PY
if [ -f /etc/fail2ban/jail.d/zzz-idleleo-trust.local ]; then
    ! grep -q '203.0.113.9' /etc/fail2ban/jail.d/zzz-idleleo-trust.local
fi
! fail2ban-client get nginx-no-host ignoreip | grep -q '203.0.113.9'
echo "PASS trust del removed the address from disk and runtime"

# S12: status, uninstall manifest cleanup and service health.
STATUS=$(idle fail2ban status)
echo "$STATUS" | head -c 600; echo
python3 - "$STATUS" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["installed"] is True, d
names = {j["name"] for j in d["jails"]}
assert "nginx-no-host" in names, names
PY
UNINSTALL=$(idle fail2ban uninstall)
echo "$UNINSTALL"
python3 - "$UNINSTALL" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
removed = set(d.get("removed", []))
assert any(p.endswith("/jail.d/nginx-no-host.local") for p in removed), removed
assert any(p.endswith("/jail.d/zzz-idleleo-incremental.local") for p in removed), removed
PY
for f in /etc/fail2ban/jail.d/nginx-badbots.local \
         /etc/fail2ban/jail.d/nginx-botsearch.local \
         /etc/fail2ban/jail.d/nginx-no-host.local \
         /etc/fail2ban/jail.d/nginx-tls-error.local \
         /etc/fail2ban/jail.d/zzz-idleleo-incremental.local \
         /etc/fail2ban/jail.d/zzz-idleleo-trust.local \
         /etc/fail2ban/filter.d/nginx-no-host.conf \
         /etc/fail2ban/filter.d/nginx-tls-error.conf \
         /etc/idleleo/v1/fail2ban.json; do
    [ ! -e "$f" ] || { echo "FAIL uninstall left managed file $f" >&2; exit 1; }
done
assert "fail2ban.service active after uninstall" bash -c '[ "$(systemctl is-active fail2ban)" = active ]'
echo "ALL_FAIL2BAN_CHECKS_PASSED"
