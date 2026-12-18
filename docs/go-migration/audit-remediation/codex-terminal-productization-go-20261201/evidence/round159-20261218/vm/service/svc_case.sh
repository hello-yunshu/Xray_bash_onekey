#!/bin/bash
# Round159 service lifecycle probe (root inside disposable VM). Read-only except
# the explicit start/stop/restart/reload, one reversible drop-in failure and the
# rotation enable/disable cycle, all restored before exit.
set -u
I=/tmp/idleleo
show() {
  echo "--- ss_443_10000"
  ss -ltn | awk '{print $4}' | grep -E ':(443|10000)$' | sort -u | tr '\n' ','
  echo
  echo "--- systemctl"
  systemctl is-active xray nginx 2>&1 | tr '\n' ' '; echo
  systemctl show -p MainPID -p ActiveState -p UnitFileState xray 2>&1 | tr '\n' ' '; echo
}

echo "===== 1. status zh human"
$I --lang zh service status; echo "rc=$?"
echo "===== 2. status en json"
$I --lang en service status --json; echo "rc=$?"
show

echo "===== 3. stop"
$I --lang zh service stop; echo "rc=$?"
show
echo "--- journal stop"
sudo journalctl -u xray --no-pager -n 6

echo "===== 4. start"
$I --lang en service start; echo "rc=$?"
show
echo "--- journal start"
sudo journalctl -u xray --no-pager -n 6

echo "===== 5. restart"
before=$(systemctl show -p MainPID --value xray)
$I --lang en service restart; echo "rc=$?"
after=$(systemctl show -p MainPID --value xray)
echo "mainpid_before=$before mainpid_after=$after"
show
echo "--- journal restart"
sudo journalctl -u xray --no-pager -n 8

echo "===== 6. reload"
$I --lang en service reload; echo "rc=$?"
show

echo "===== 7. failure injection (drop-in ExecStartPre=/bin/false)"
mkdir -p /etc/systemd/system/xray.service.d
printf '[Service]\nExecStartPre=/bin/false\n' > /etc/systemd/system/xray.service.d/zz-r159-fail.conf
systemctl daemon-reload
$I --lang zh service restart; echo "rc=$?"
show
echo "--- journal failure"
sudo journalctl -u xray --no-pager -n 12
echo "--- status during failure"
$I --lang zh status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({"service":d["service"],"drift":d["drift"]},ensure_ascii=False))'
rm -f /etc/systemd/system/xray.service.d/zz-r159-fail.conf
rmdir /etc/systemd/system/xray.service.d 2>/dev/null
systemctl daemon-reload
echo "===== 8. recover from failure"
$I --lang zh service start; echo "rc=$?"
show

echo "===== 9. logs show (journal source)"
$I --lang en xray logs show --kind error --lines 3; echo "rc=$?"
echo "--- file logs"
ls -l /var/log/xray/ 2>&1
echo "--- access tail"
tail -3 /var/log/xray/access.log 2>&1

echo "===== 10. rotation enable"
$I --lang en xray logs rotate enable --json; echo "rc=$?"
echo "--- logrotate dry-run"
conf=$(ls /etc/logrotate.d/*idleleo* /etc/logrotate.d/*xray* 2>/dev/null | head -1)
echo "conf=$conf"
[ -n "$conf" ] && logrotate -d "$conf" 2>&1 | tail -25
echo "--- timer"
systemctl list-timers --all --no-pager 2>&1 | grep -iE 'logrotate|idleleo|xray' | head -5
echo "===== 11. rotation disable"
$I --lang en xray logs rotate disable --json; echo "rc=$?"
ls -l /etc/logrotate.d/ 2>&1 | grep -iE 'xray|idleleo' || echo "no_managed_logrotate_left"
echo "===== 12. service logs json"
$I --lang en service logs --lines 3 --json | head -20; echo "rc=$?"
echo "===== 13. final state"
show
