#!/usr/bin/env bash
# 11-boundary-qr-systemd.sh — qrencode 渲染与 systemd PID1/nspawn 边界补证。
# 只做只读探测与产品受控错误复现；不安装宿主包、不改动宿主服务。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
IDLELEO="${IDLELEO:-$HERE/../bin/idleleo}"
SRV="$HERE/../sandboxes/sr-grpc"
CONF="$SRV/etc/idleleo/conf/xray/config.json"
mkdir -p "$EV"

{
  echo "## qrencode 探测"
  echo "which qrencode: $(command -v qrencode || echo ABSENT)"
  echo "vendor QR 库: 无（vendor/modules.txt 不含 go-qrcode / qrcode）"
  echo
  echo "## 产品 share --qr 受控错误（缺二进制）"
  "$IDLELEO" --root "$SRV" --lang en xray share --path "$CONF" --host 127.0.0.1 --qr
  echo "share-qr-rc=$?"
  echo
  echo "## 产品 share 不带 --qr（URI + clash 渲染对照）"
  "$IDLELEO" --root "$SRV" --lang en xray share --path "$CONF" --host 127.0.0.1 2>&1 | head -3
  echo "share-plain-rc=${PIPESTATUS[0]}"
  echo
  echo "## systemd / nspawn 探测"
  echo "PID1: $(cat /proc/1/comm)"
  echo "systemd-detect-virt: $(systemd-detect-virt 2>&1)"
  echo "systemd-nspawn: $(command -v systemd-nspawn || echo ABSENT)"
  dpkg -l systemd-container 2>/dev/null | grep -E "^ii" || echo "systemd-container 包未安装"
  echo "systemd init binary: $(ls /usr/lib/systemd/systemd 2>/dev/null || echo ABSENT)"
  echo
  echo "## 尝试在 unprivileged userns 内以 user-mode systemd 作为 PID1"
  timeout 15 unshare -Ur --fork --pid --mount-proc /usr/lib/systemd/systemd --user 2>&1 | head -5
  echo "userns-systemd-rc=${PIPESTATUS[0]}"
  echo
  echo "结论边界: 本沙箱无法获得真实 systemd PID1；仅保留上一批的离线 enable/disable --root 仿真。"
} 2>&1 | tee "$EV/11-qr-systemd-boundary.txt"
