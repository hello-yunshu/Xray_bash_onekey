#!/usr/bin/env bash
# 09-boundary-probe.sh — 记录 ACME / qrencode 在本沙箱的可达性与环境边界。
# 只做只读探测与事实记录；未在沙箱跑通的签发流程明确标注为边界，不冒充真实验证。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
mkdir -p "$EV"

{
  echo "## ACME CA reachability (curl -s -o /dev/null -w http=%{http_code} time=%{time_total}s)"
  for u in \
    "https://acme-staging-v02.api.letsencrypt.org/directory" \
    "https://acme-v02.api.letsencrypt.org/directory"; do
    curl -s -m 10 -o /dev/null -w "$u http=%{http_code}\n" "$u"
  done

  echo
  echo "## local boundary"
  echo "- 沙箱无公网可解析域名、无公网入站端口；HTTP-01 / TLS-ALPN challenge 无法在本沙箱真实求解。"
  echo "- Pebble 官方 release 无预编译 linux_amd64 二进制；vendor 树不含 lego 测试依赖；本沙箱未做源码构建。"
  echo "- 产品 ACME 走 lego v5 库内实现（internal/acme），无外部 acme.sh/certbot 调用；CLI 必须显式 --directory 才联系 CA。"

  echo
  echo "## qrencode"
  echo "- apt 列表为空；archive.ubuntu.com 返回 403；aliyun 镜像可下 qrencode_4.1.1-1build2_amd64.deb，但依赖 libqrencode4 未解决。"
  echo "- 产品 --qr 在缺二进制时返回受控错误（terminalQR，internal/cli/xray.go）；本沙箱未完成真实 QR 渲染。"
} 2>&1 | tee "$EV/09-acme-qrencode-boundary.txt"
