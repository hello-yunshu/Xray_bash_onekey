#!/usr/bin/env bash
# 10-uninstall-deps.sh — 沙箱内实测 uninstall（保留 / --purge）与 deps check/install 闸门。
# 全程只写 disposable 沙箱；deps install 不触达宿主包管理器（不执行真实 apt-get）。
# 不改产品源码；状态写在 work/VIRTUAL/sandboxes/ 与 evidence/。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
RB="$HERE/../sandboxes"
XRAY="${XRAY:-$HERE/../bin/xray}"
IDLELEO="${IDLELEO:-$HERE/../bin/idleleo}"
mkdir -p "$EV"

install_sandbox() {
  root="$1"; label="$2"
  rm -rf "$root"; mkdir -p "$root/etc/idleleo/share/xray"
  printf 'I_ACCEPT_DISPOSABLE_SANDBOX' > "$root/.idleleo-phase01-sandbox"
  cp "$HERE/../bin/geoip.dat" "$HERE/../bin/geosite.dat" "$root/etc/idleleo/share/xray/"
  IDLELEO="$IDLELEO" XRAY="$XRAY" ROOT="$root" unshare -Urm bash -c '
    mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/xray &&
    "$IDLELEO" --root "$ROOT" --lang en --json xray install \
      --binary "$XRAY" --mode reality --transport ws \
      --server-names "www.example.com" --domain "www.example.com" \
      --port 13457 --no-service --allow-non-loopback
  ' > "$EV/10-install-$label.json" 2> "$EV/10-install-$label.err"
  echo "[$label] install rc=$?"
}

path_state() {
  root="$1"
  echo "  config.json: $([ -f "$root/etc/idleleo/conf/xray/config.json" ] && echo PRESENT || echo GONE)"
  echo "  binary usr/local/bin/xray: $([ -f "$root/usr/local/bin/xray" ] && echo PRESENT || echo GONE)"
  echo "  unit etc/systemd/system/xray.service: $([ -f "$root/etc/systemd/system/xray.service" ] && echo PRESENT || echo GONE)"
  echo "  nginx dir etc/idleleo/conf/nginx: $([ -d "$root/etc/idleleo/conf/nginx" ] && echo PRESENT || echo GONE)"
  echo "  log dir var/log/xray: $([ -d "$root/var/log/xray" ] && echo PRESENT || echo GONE)"
}

# ---------- 1) uninstall 默认保留 ----------
KEEP="$RB/sr-uninstall-keep"
install_sandbox "$KEEP" keep
echo "== keep 安装后状态 =="; path_state "$KEEP"

IDLELEO="$IDLELEO" ROOT="$KEEP" unshare -Urm bash -c '
  mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/xray &&
  "$IDLELEO" --root "$ROOT" --lang en --json xray uninstall
' > "$EV/10-uninstall-keep.json" 2> "$EV/10-uninstall-keep.err"
echo "[keep] uninstall rc=$?"
echo "== keep 卸载后状态 =="; path_state "$KEEP"

# ---------- 2) uninstall --purge ----------
PURGE="$RB/sr-uninstall-purge"
install_sandbox "$PURGE" purge
echo "== purge 安装后状态 =="; path_state "$PURGE"

IDLELEO="$IDLELEO" ROOT="$PURGE" unshare -Urm bash -c '
  mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/xray &&
  "$IDLELEO" --root "$ROOT" --lang en --json xray uninstall --purge
' > "$EV/10-uninstall-purge.json" 2> "$EV/10-uninstall-purge.err"
echo "[purge] uninstall rc=$?"
echo "== purge 卸载后状态 =="; path_state "$PURGE"

# ---------- 3) deps check（只读，宿主侧） ----------
echo "== deps check (read-only) =="
"$IDLELEO" --lang en deps check > "$EV/10-deps-check.txt" 2>&1
echo "deps-check-rc=$?"

# ---------- 4) deps install 闸门（不执行真实包安装） --------
: > "$EV/10-deps-install-gates.txt"
echo "## 4a. marked sandbox 根 + --yes，非 root（期望拒绝：rootRequired rc=6）" >> "$EV/10-deps-install-gates.txt"
"$IDLELEO" --root "$KEEP" --lang en deps install --yes >> "$EV/10-deps-install-gates.txt" 2>&1
echo "rc=$?" >> "$EV/10-deps-install-gates.txt"

echo "## 4b. 未标记沙箱根（期望拒绝：sandboxRefused rc=2）" >> "$EV/10-deps-install-gates.txt"
UNMARKED="$RB/sr-uninstall-unmarked"; rm -rf "$UNMARKED"; mkdir -p "$UNMARKED"
"$IDLELEO" --root "$UNMARKED" --lang en deps install --yes >> "$EV/10-deps-install-gates.txt" 2>&1
echo "rc=$?" >> "$EV/10-deps-install-gates.txt"

echo "## 4c. 宿主根 + 非 root（期望拒绝：rootRequired rc=6）" >> "$EV/10-deps-install-gates.txt"
"$IDLELEO" --lang en deps install --yes >> "$EV/10-deps-install-gates.txt" 2>&1
echo "rc=$?" >> "$EV/10-deps-install-gates.txt"

echo "## 4d. 未知子命令（期望 usage rc=2）" >> "$EV/10-deps-install-gates.txt"
"$IDLELEO" --lang en deps frobnicate >> "$EV/10-deps-install-gates.txt" 2>&1
echo "rc=$?" >> "$EV/10-deps-install-gates.txt"

echo "## 4e. unshare root + 临时 /var/log，缺 --yes（期望拒绝：confirm rc=2）" >> "$EV/10-deps-install-gates.txt"
IDLELEO="$IDLELEO" unshare -Urm bash -c '
  mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/idleleo &&
  "$IDLELEO" --lang en deps install
' >> "$EV/10-deps-install-gates.txt" 2>&1
echo "rc=$?" >> "$EV/10-deps-install-gates.txt"

cat "$EV/10-deps-install-gates.txt"
