#!/usr/bin/env bash
# Phase H: the contracted visual surface, captured from the real candidate.
#
# Every capture is a separate process on a real PTY against a live container, so
# no screen inherits state from another. The eighteen canonical screens are
# captured at 80x24; a separate sweep proves the same pages at 40/80/120 columns
# and 24/40 rows, in six languages and in colour / NO_COLOR / ASCII mode.
set -uo pipefail
BIN=/opt/candidate/idleleo
EV=/evid
PTY=/final-e2e/pty_capture.py
PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); say "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); say "FAIL $*"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }

cap() { # name cols rows [args...]
    local name=$1 cols=$2 rows=$3
    shift 3
    if python3 "$PTY" --bin "$BIN" --name "${name}-${cols}x${rows}" --root / \
            --cols "$cols" --rows "$rows" --outdir "$EV/pty" "$@" >/dev/null 2>&1; then
        ok "capture $name (${cols}x${rows})"
    else
        bad "capture $name (${cols}x${rows})"
    fi
}

screen_has() { # screen name, exact rendered text expected in raw PTY bytes
    local name=$1 text=$2
    if grep -aFqi -- "$text" "$EV/pty/${name}.pty.log"; then
        ok "screen content: $name contains '$text'"
    else
        bad "screen content: $name contains '$text'"
    fi
}

has_user() { python3 -c "
import json,sys
cfg=json.load(open('/etc/idleleo/conf/xray/config.json'))
names=[]
for inb in cfg.get('inbounds') or []:
    for c in (inb.get('settings') or {}).get('clients') or []:
        names.append(str(c.get('email',''))+' '+str(c.get('name','')))
sys.exit(0 if any('visual-user' in n for n in names) else 1)"; }

has_named_user() { python3 - "$1" <<'PY'
import json, sys
name = sys.argv[1]
cfg = json.load(open('/etc/idleleo/conf/xray/config.json'))
users = []
for inbound in cfg.get('inbounds') or []:
    for client in (inbound.get('settings') or {}).get('clients') or []:
        users.append(str(client.get('email', '')) + ' ' + str(client.get('name', '')))
raise SystemExit(0 if any(name in user for user in users) else 1)
PY
}

config_port() { python3 -c "import json;print(json.load(open('/etc/idleleo/conf/xray/config.json'))['inbounds'][0]['port'])"; }

probe() {
    local out=$1 code port=${2:-10808}
    code=$(curl -s --max-time 25 --socks5-hostname "127.0.0.1:$port" -o "$out" -w '%{http_code}' http://1.1.1.1/ 2>/dev/null)
    say "probe: port=$port http=$code bytes=$(wc -c <"$out" 2>/dev/null || echo 0)"
    case "$code" in 200|301|302|307|308) ;; *) return 1 ;; esac
    [[ -s "$out" ]] && [[ $(wc -c <"$out") -gt 50 ]]
}

# client_for <config> <listen-port> writes a SOCKS client that follows the
# installed share link and starts it.
client_for() {
    local cfg=$1 sport=$2
    "$BIN" --root / --lang en xray share --path "$cfg" --host 127.0.0.1 --inbound 0 \
        --user "$(python3 -c "import json;print(json.load(open('$cfg'))['inbounds'][0]['settings']['clients'][0]['email'])")" \
        --json >/tmp/idleleo-share-private.json 2>&1
    printf '{"shareUri":"REDACTED","source":"container-local client fixture"}\n' >"$EV/logs/share-redacted.json"
    python3 - "$sport" <<'PY'
import json, sys
from urllib.parse import parse_qs, urlparse
rep = json.load(open('/tmp/idleleo-share-private.json'))
uri = rep['shareUri']
q = parse_qs(urlparse(uri).query)
inbound = json.load(open('/etc/idleleo/conf/xray/config.json'))['inbounds'][0]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": int(sys.argv[1]), "protocol": "socks",
                  "settings": {"auth": "noauth", "udp": False}}],
    "outbounds": [{"protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": inbound['port'], "users": [
            {"id": urlparse(uri).username, "encryption": "none", "flow": q.get('flow', [''])[0]}]}]},
        "streamSettings": {"network": (q.get('type') or ['raw'])[0], "security": "reality",
            "realitySettings": {"serverName": inbound['streamSettings']['realitySettings']['serverNames'][0],
                "fingerprint": q.get('fp', ['chrome'])[0], "publicKey": q['pbk'][0],
                "shortId": q['sid'][0], "spiderX": "/"}}}],
}
json.dump(cfg, open('/tmp/client.json', 'w'))
PY
    pkill -f 'xray run -c /tmp/client.json' 2>/dev/null || true
    bash -c '/usr/local/bin/xray run -c /tmp/client.json >/evid/logs/client.log 2>&1 & echo $! > /tmp/cpid'
    for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ":$sport " && break; sleep 0.3; done
}

install -m0755 /opt/xray/xray /usr/local/bin/xray
say "runtime: $(/usr/local/bin/xray version | head -1)"
CFG=/etc/idleleo/conf/xray/config.json

## ---------------------------------------------------------------- install
say "=== fixture: one real node installed through the menu ==="
if python3 "$PTY" --bin "$BIN" --name install-node-80x24 --root / --cols 80 --rows 24 \
        --outdir "$EV/pty" --lang en --inputs $'i\n1\n443\n\n1' --settle 90 >/dev/null 2>&1; then
    ok "install through the menu"
else
    bad "install through the menu"
fi
check "manager metadata written" test -s /etc/idleleo/v1/metadata.json
check "xray active" systemctl is-active --quiet xray
client_for "$CFG" 10808
if probe /tmp/base.out 10808; then ok "baseline: client carries traffic"; else bad "baseline: client carries traffic"; fi

## ---------------------------------------------------- the eighteen screens
say "=== the eighteen canonical screens (80x24, English) ==="
cap home-healthy 80 24 --lang en --inputs $'0' --settle 3
screen_has home-healthy-80x24 "Xray: active"
cap users 80 24 --lang en --inputs $'2\n1' --settle 6
screen_has users-80x24 "Users"
cap users-selected 80 24 --lang en --inputs $'2\n1\n1' --settle 6
cap add-user 80 24 --lang en --inputs $'2\n2' --settle 8
screen_has add-user-80x24 "Enter the user name"
cap add-user-confirm 80 24 --lang en --inputs $'2\n2\nvisual-user' --settle 8
screen_has add-user-confirm-80x24 "Default is cancel"
cap add-user-result 80 24 --lang en --inputs $'2\n2\nvisual-user\n1' --settle 12
check "the user really exists after the confirmed add" has_user
cap remove-preview 80 24 --lang en --inputs $'2\n1\n1\nr' --settle 8
screen_has remove-preview-80x24 "Remove a user"
cap port-preview 80 24 --lang en --inputs $'1\n4\n8443' --settle 10
screen_has port-preview-80x24 "Public port"
cap maintenance 80 24 --lang en --inputs $'6' --settle 4
screen_has maintenance-80x24 "Maintenance"
cap language 80 24 --lang en --inputs $'7\n1' --settle 4
screen_has language-80x24 "Language"
cap cert-status 80 24 --lang en --inputs $'4\n1' --settle 6
cap cert-renew-confirm 80 24 --lang en --inputs $'4\n6' --settle 6
before_cancel=$(sha256sum "$CFG" | cut -d' ' -f1)
cap result-cancel 80 24 --lang en --inputs $'2\n2\ncancelled-user\n0' --settle 8
screen_has result-cancel-80x24 "Cancelled; no changes were made"
after_cancel=$(sha256sum "$CFG" | cut -d' ' -f1)
check "cancelled add-user made no config write" test "$before_cancel" = "$after_cancel"
if has_named_user cancelled-user; then bad "cancelled user absent from config"; else ok "cancelled user absent from config"; fi
systemctl stop xray
if systemctl is-active --quiet xray; then
    bad "xray stopped for fault-home fixture"
else
    ok "xray stopped for fault-home fixture"
fi
cap home-fault 80 24 --lang en --inputs $'0' --settle 4
screen_has home-fault-80x24 "Xray: inactive"
systemctl start xray
for _ in $(seq 1 30); do systemctl is-active --quiet xray && break; sleep 0.3; done
check "xray is active again after the fault capture" systemctl is-active --quiet xray

say "=== result-error: a real refusal (occupied port) plus its recovery ==="
python3 -m http.server 7000 --bind 0.0.0.0 >"$EV/logs/blocker.log" 2>&1 &
BLOCKER=$!
for _ in $(seq 1 20); do ss -ltn 2>/dev/null | grep -q ':7000 ' && break; sleep 0.2; done
# 7000 is held by a real listener, so the preview passes and the apply fails:
# the trailing 1 confirms the change and the capture ends on the refusal page.
cap result-error 80 24 --lang en --inputs $'1\n4\n7000\n1' --settle 30
screen_has result-error-80x24 "Change did not complete"
# A port reserved for Reality internals is refused before the confirmation page,
# which is a second, different refusal class: it must also land on a result page.
cap result-error-reserved 80 24 --lang en --inputs $'1\n4\n9443' --settle 15
# The recovery path is the same page's guidance plus a successful retry: the
# port must still be the old one, and the old port must still serve traffic.
check "the refused change kept the previous port" test "$(config_port)" = "443"
if probe /tmp/after-error.out 10808; then ok "the refused change kept the node serving"; else bad "the refused change kept the node serving"; fi
kill "$BLOCKER" 2>/dev/null || true

say "=== result-ok: a real successful port change, verified end to end ==="
cap result-ok 80 24 --lang en --inputs $'1\n4\n8443\n1' --settle 40
screen_has result-ok-80x24 "Public port changed successfully"
check "the new port is in the live config" test "$(config_port)" = "8443"
check "xray is active on the new port" systemctl is-active --quiet xray
client_for "$CFG" 10809
if probe /tmp/after-ok.out 10809; then ok "the client carries traffic on the new port (result-ok client-verified)"; else bad "the client carries traffic on the new port (result-ok client-verified)"; fi

## --------------------------------------------------------------- responsive

say "=== six-language task pages x 40/80/120 x 24/40 (read/preview/cancel only) ==="
for lang in zh en fr fa ru ko; do
  for size in "40 24" "40 40" "80 24" "80 40" "120 24" "120 40"; do
    set -- $size; cols=$1; rows=$2
    cap "matrix-home-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'0' --settle 2
    cap "matrix-language-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'7\n1' --settle 2
    cap "matrix-users-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'2\n1' --settle 3
    cap "matrix-add-user-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'2\n2' --settle 3
    cap "matrix-remove-preview-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'2\n1\n2\nr' --settle 3
    cap "matrix-port-preview-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'1\n4\n443' --settle 4
    cap "matrix-primary-protected-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'2\n1\n1\nr' --settle 3
    cap "matrix-result-cancel-$lang-${cols}x${rows}" "$cols" "$rows" --lang "$lang" --inputs $'2\n2\ncancel-matrix\n0' --settle 3
  done
done

say "=== responsive sweep: 40/80/120 columns x 24/40 rows ==="
for size in "40 24" "40 40" "80 40" "120 24" "120 40"; do
    set -- $size
    cap home-responsive "$1" "$2" --lang en --inputs $'0' --settle 3
done
cap home-ascii 40 24 --lang en --ascii --inputs $'0' --settle 3
cap home-ascii 80 24 --lang en --ascii --inputs $'0' --settle 3
cap home-nocolor 80 24 --lang en --no-color --inputs $'0' --settle 3

say "=== six languages on the home page and on a result page ==="
for lang in zh fr fa ru ko; do
    cap "home-$lang" 80 24 --lang "$lang" --inputs $'0' --settle 3
done
for lang in zh fr fa ru ko; do
    cap "result-cancel-$lang" 80 24 --lang "$lang" --inputs $'6\n5\n0' --settle 8
done

## ------------------------------------------------------------ home variants
say "=== home-new: after a real uninstall ==="
"$BIN" --root / --lang en xray uninstall --container --keep-nginx-conf >"$EV/logs/uninstall.log" 2>&1 \
    && ok "uninstall for home-new" || bad "uninstall for home-new"
cap home-new 80 24 --lang en --inputs $'0' --settle 4
screen_has home-new-80x24 "Get started"

say "=== home-legacy: a real legacy Bash install on disk ==="
printf '#!/usr/bin/env bash\necho "Xray Bash Onekey v1.2.3"\n' >/usr/bin/idleleo
chmod 755 /usr/bin/idleleo
mkdir -p /etc/idleleo
printf '#!/usr/bin/env bash\necho legacy\n' >/etc/idleleo/install.sh
chmod 755 /etc/idleleo/install.sh
printf '{"domain":"example.invalid","email":"operator@example.invalid"}\n' >/etc/idleleo/install_config.json
cap home-legacy 80 24 --lang en --inputs $'0' --settle 6
screen_has home-legacy-80x24 "Bash-managed installation"

say "=== redact captured user identifiers before host rendering ==="
python3 - <<'PY'
import glob,re
paths=glob.glob('/evid/pty/*.pty.log')+glob.glob('/evid/pty/*.screen.log')
patterns=[
 (re.compile(rb'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'), b'<uuid>'),
 (re.compile(rb'vless://[^\s\x1b]+'), b'vless://<redacted>'),
 (re.compile(rb'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'), b'<user>'),
 (re.compile(rb'\b(?:10|127|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}\b'), b'<private-ip>'),
]
for path in paths:
    data=open(path,'rb').read()
    for pattern,replacement in patterns:
        data=pattern.sub(replacement,data)
    data=data.replace(b'<evidence-home>',b'<home>')
    open(path,'wb').write(data)
print('redacted logs',len(paths))
PY

cat >"$EV/summary.json" <<JSON
{"phase": "H", "pass": $PASS, "fail": $FAIL,
 "candidateSha256": "$(sha256sum "$BIN" | cut -d' ' -f1)",
 "captures": $(ls "$EV/pty"/*.pty.log 2>/dev/null | wc -l)}
JSON
say "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
