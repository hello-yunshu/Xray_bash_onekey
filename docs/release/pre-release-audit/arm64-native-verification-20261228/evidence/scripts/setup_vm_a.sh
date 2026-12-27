#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends nginx libnginx-mod-stream curl jq fail2ban expect qrencode gettext bc cron shellcheck iproute2 util-linux dnsutils nftables iptables git python3 ca-certificates unzip xz-utils tar procps psmisc lsof openssl openssh-client file >/dev/null
rm -f /etc/fail2ban/jail.d/defaults-debian.conf

cd /tmp
curl -fSL --retry 8 --retry-all-errors --retry-delay 2 -C - -o go.tgz https://go.dev/dl/go1.27.4.linux-arm64.tar.gz
echo "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92  go.tgz" | sha256sum -c -
rm -rf /usr/local/go && tar -C /usr/local -xzf go.tgz && rm go.tgz

mkdir -p /opt/xray /tmp/xrayz && cd /tmp/xrayz
curl -fSL --retry 8 --retry-all-errors --retry-delay 2 -C - -o xray.zip https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip
echo "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be  xray.zip" | sha256sum -c -
unzip -q -o xray.zip xray && install -D -m 0755 xray /opt/xray/xray

mkdir -p /opt/audit/geo /opt/audit/out/gates/release-evidence /opt/audit/out/release
chmod 755 /opt /opt/audit
cd /opt/audit/geo
REL=$(curl -fsSL https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest | python3 -c 'import sys,json; print(json.load(sys.stdin)["tag_name"])')
echo "$REL" > release-tag.txt
curl -fSL --retry 8 --retry-all-errors --retry-delay 2 -C - -o geoip.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/$REL/geoip.dat
curl -fSL --retry 8 --retry-all-errors --retry-delay 2 -C - -o geosite.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/$REL/geosite.dat
sha256sum geoip.dat geosite.dat > SHA256SUMS

cd /opt/audit
git clone -q https://github.com/hello-yunshu/Xray_bash_onekey.git repo
git -C repo checkout -q 0d3bb445af87f0230f3c0193e17982c3cb6d6572
git clone -q https://github.com/hello-yunshu/Xray_bash_onekey.git legacy
git -C legacy checkout -q 380175139a0cae4bcad6f4ce4e0bd3b9006a87fc
git -C repo rev-parse HEAD > /opt/audit/out/source_commit.txt
sha256sum legacy/install.sh > /opt/audit/out/legacy_install_sha256.txt
chmod -R a+rX /opt/audit

cd /opt/audit/repo
export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local PATH=/usr/local/go/bin:$PATH
VERSION=0.3.0-rc.3+arm64-audit.20261228 bash packaging/build-go-release.sh /opt/audit/out/release > /opt/audit/out/release_build.log 2>&1
git status --porcelain --untracked-files=all > /opt/audit/out/repo_clean_after_build.txt
chmod -R a+rX /opt/audit
echo SETUP_OK