#!/usr/bin/env bash
# 00-probe-env.sh — 环境能力探测（只读，不改产品源码）
# 输出同时写到 stdout 与 evidence/00-env-probe.txt
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
mkdir -p "$EV"
LOG="$EV/00-env-probe.txt"
: > "$LOG"

probe() { echo -e "\n===== $* ====="; }

{
probe "identity / kernel"
uname -a
echo "--- /etc/os-release ---"
head -8 /etc/os-release 2>/dev/null
whoami
id

probe "user namespace knobs"
echo "unprivileged_userns_clone: $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo '(absent)')"
echo "--- /proc/self/uid_map ---"; cat /proc/self/uid_map
echo "--- /proc/self/gid_map ---"; cat /proc/self/gid_map

probe "namespace support: unshare -Urn"
if unshare -Urn true 2>"$EV/00-unshare-urn.err"; then echo "unshare -Urn: OK"; else echo "unshare -Urn: FAIL"; fi
probe "namespace support: unshare -Urm"
if unshare -Urm true 2>"$EV/00-unshare-urm.err"; then echo "unshare -Urm: OK"; else echo "unshare -Urm: FAIL"; fi

probe "capabilities"
grep -E 'Cap(Eff|Bnd|Amb|Prm)' /proc/self/status
python3 - <<'PY'
import re
s=open('/proc/self/status').read()
eff=int(re.search(r'CapEff:\s*([0-9a-f]+)',s).group(1),16)
print("CAP_NET_ADMIN set:", bool(eff & (1<<12)))
print("CAP_SYS_ADMIN set:", bool(eff & (1<<21)))
PY

probe "loopback / firewall tools"
ip addr show lo 2>/dev/null || echo "ip: unavailable"
for t in iptables nft ebtables; do
  if command -v "$t" >/dev/null 2>&1; then echo "$t: $($t --version 2>&1 | head -1)"; else echo "$t: not installed"; fi
done

probe "cgroup"
ls /sys/fs/cgroup 2>/dev/null | head -20 || echo "cgroup fs: absent"
mount | grep -E 'cgroup|nsfs' | head

probe "tool versions"
for t in go git curl wget openssl nginx qrencode jq docker systemctl systemd-run nc socat python3 sha256sum unshare mount tar gzip base64; do
  if command -v "$t" >/dev/null 2>&1; then
    v="$($t --version 2>&1 | head -1)"; [ -z "$v" ] && v="$($t -V 2>&1 | head -1)"
    echo "$t: $v"
  else echo "$t: NOT FOUND"; fi
done

probe "listening ports (host)"
ss -tlnp 2>/dev/null | head -30 || netstat -tlnp 2>/dev/null | head -30 || echo "no ss/netstat"
} 2>&1 | tee "$LOG"

echo "---- probe done, log: $LOG ----"
