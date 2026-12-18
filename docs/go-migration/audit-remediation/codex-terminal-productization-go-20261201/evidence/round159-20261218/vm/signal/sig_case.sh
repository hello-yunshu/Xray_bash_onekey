#!/bin/bash
# Round159 signal-injection case (runs as root inside the disposable VM).
# args: lang action target_port signal
#   action: port | user
#   signal: int | pty
set -u
lang="$1"; action="$2"; port="$3"; sig="$4"
CFG=/etc/idleleo/conf/xray/config.json
JOURNAL=/var/lib/idleleo/transactions/phase01.json
VAL=/usr/local/bin/xray
SVC=/usr/local/bin/xray-apply-slow

before_sha=$(sha256sum "$CFG" | awk '{print $1}')
before_ports=$(ss -ltn | awk '{print $4}' | grep -E ':(443|8443)$' | sort -u | tr '\n' ',')
before_entry=$(python3 - "$CFG" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
i=c['inbounds'][0]
print("inbound=%s port=%s transport=%s security=%s users=%d" % (
    i.get('listen'), i.get('port'), i.get('streamSettings',{}).get('network'),
    i.get('streamSettings',{}).get('security'), len(i.get('settings',{}).get('clients',[]))))
PY
)

if [ "$action" = "port" ]; then
  CMD="/tmp/idleleo --lang $lang change set-inbound-port --sandbox / --port $port --validator $VAL --service $SVC --json"
else
  CMD="/tmp/idleleo --lang $lang xray user add --sandbox / --email r159-signal-$lang --validator $VAL --service $SVC --json"
fi

if [ "$sig" = "pty" ]; then
  python3 - "$CMD" <<'PY' > /tmp/sig-out.json 2>/tmp/sig-err.log
import os, pty, sys, time, termios, struct, fcntl, signal
cmd = sys.argv[1]
pid, fd = pty.fork()
if pid == 0:
    os.execv("/bin/sh", ["/bin/sh", "-c", cmd])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
# Send a real Ctrl-C through the line discipline 2s after start, independent
# of output activity, so the signal lands while the service wrapper is asleep.
import threading
timer = threading.Timer(2.0, lambda: None)
buf = b""
timer.cancel()


def inject():
    try:
        os.write(fd, b"\x03")
    except Exception:
        pass


t = threading.Timer(2.0, inject)
t.start()
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    buf += chunk
t.cancel()
_, status = os.waitpid(pid, 0)
sys.stdout.write(buf.decode("utf-8", "replace"))
code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status
sys.stderr.write("\n[pty] ldisc_ctrl_c=1 exit=%s\n" % code)
PY
  rc=$?
  pty_rc=$(grep -o 'exit=[-0-9]*' /tmp/sig-err.log | tail -1)
  echo "pty_ctrl_c_rc=$pty_rc"
else
  $CMD > /tmp/sig-out.json 2>/tmp/sig-err.log &
  pid=$!
  sleep 2
  kill -INT $pid
  wait $pid
  rc=$?
fi

after_sha=$(sha256sum "$CFG" | awk '{print $1}')
after_ports=$(ss -ltn | awk '{print $4}' | grep -E ':(443|8443)$' | sort -u | tr '\n' ',')
after_entry=$(python3 - "$CFG" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
i=c['inbounds'][0]
print("inbound=%s port=%s transport=%s security=%s users=%d" % (
    i.get('listen'), i.get('port'), i.get('streamSettings',{}).get('network'),
    i.get('streamSettings',{}).get('security'), len(i.get('settings',{}).get('clients',[]))))
PY
)
validator=$(/usr/local/bin/xray -test -config "$CFG" 2>&1 | tail -1)

echo "case=$action lang=$lang signal=$sig port_arg=$port"
echo "before_sha=$before_sha"
echo "after_sha=$after_sha"
echo "readback_match=$([ "$before_sha" = "$after_sha" ] && echo YES || echo NO)"
echo "before_entry=$before_entry"
echo "after_entry=$after_entry"
echo "before_ports=$before_ports"
echo "after_ports=$after_ports"
echo "validator=$validator"
echo "cmd_rc=$rc"
echo "--- stdout"
cat /tmp/sig-out.json
echo "--- stderr"
cat /tmp/sig-err.log
echo "--- journal_last"
python3 - "$JOURNAL" <<'PY'
import json,sys
try:
    e=json.load(open(sys.argv[1]))
except Exception as exc:
    print("journal_unreadable=%s" % exc); raise SystemExit
if isinstance(e, list) and e:
    e=e[-1]
print(json.dumps({k:e.get(k) for k in ("id","state","target","servicePath","oldSha256","newSha256","serviceExit","reason","startedAt","updatedAt")}, sort_keys=True))
PY
echo "--- services"
systemctl is-active xray nginx
