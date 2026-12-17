#!/usr/bin/env bash
# Trusted native bootstrap for the Rill Xray Agent bundle.
#
# Trust model: the bundle digest and the native helper digest must both come
# from an external pin (immutable Release checksum, canonical pin, or an
# explicit offline pin). Nothing here derives an expected digest from the
# bundle it is about to verify, and no network access happens unless the caller
# explicitly sets RILL_XRAY_AGENT_BUNDLE_URL.
set -euo pipefail
# Private work area.  A private (0700) directory keeps the verified tree and the
# verified helper unreachable by other local accounts; `mkdir -p` keeps the run
# alive if the temp filesystem is remounted underneath a booting PID1 container.
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rill-xray-agent.XXXXXXXX") || {
    echo '无法创建 Rill 私有临时目录' >&2
    exit 66
}
chmod 700 "$TMP" 2>/dev/null || true
trap 'rm -rf "$TMP"' EXIT
EXPECTED_SHA256=${RILL_XRAY_AGENT_BUNDLE_SHA256:-}
BUNDLE=${RILL_XRAY_AGENT_BUNDLE_FILE:-}
if [[ -z "$BUNDLE" && -n "${RILL_XRAY_AGENT_BUNDLE_URL:-}" ]]; then
    BUNDLE="$TMP/bundle.tar.gz"
    curl -fsSL --connect-timeout 10 --max-time 120 --retry 2 \
      "$RILL_XRAY_AGENT_BUNDLE_URL" -o "$BUNDLE"
fi
[[ -n "$BUNDLE" && -f "$BUNDLE" ]] || { echo 'Rill bundle 未明确指定（需要 RILL_XRAY_AGENT_BUNDLE_FILE 或 RILL_XRAY_AGENT_BUNDLE_URL）' >&2; exit 64; }
[[ "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo 'Rill bundle SHA-256 未明确指定' >&2; exit 64; }
actual=$(sha256sum "$BUNDLE" | awk '{print $1}')
[[ "$actual" == "$EXPECTED_SHA256" ]] || { echo 'Rill 安装包 SHA-256 校验不匹配' >&2; exit 65; }

# ---------------------------------------------------------------------------
# Independent native bootstrap trust anchor.
#
# RILL_XRAY_AGENT_HELPER_FILE is the already-downloaded static helper for this
# host; RILL_XRAY_AGENT_HELPER_SHA256 MUST come from an external trusted pin
# (immutable release checksum/manifest or downstream-reviewed pin), never from
# the bundle being verified. The helper then verifies the outer bundle digest,
# decompresses and validates every member before invoking system tar.
#
# RILL_XRAY_AGENT_INSTALL_HELPER is only an alias for the same file: it never
# waives the external pin and may never name a different file than
# RILL_XRAY_AGENT_HELPER_FILE, otherwise a caller could verify one helper and
# execute another.
HELPER_FILE=${RILL_XRAY_AGENT_HELPER_FILE:-}
HELPER_ALIAS=${RILL_XRAY_AGENT_INSTALL_HELPER:-}
if [[ -n "$HELPER_FILE" && -n "$HELPER_ALIAS" && "$HELPER_ALIAS" != "$HELPER_FILE" ]]; then
    echo 'RILL_XRAY_AGENT_INSTALL_HELPER 与 RILL_XRAY_AGENT_HELPER_FILE 指向不同文件：拒绝“校验 A 却执行 B”' >&2
    exit 65
fi
HELPER=${HELPER_FILE:-$HELPER_ALIAS}
if [[ -z "$HELPER" ]]; then
    echo '缺少独立可信 native bootstrap helper（RILL_XRAY_AGENT_HELPER_FILE + RILL_XRAY_AGENT_HELPER_SHA256）' >&2
    echo '离线环境不会自动联网：请随包提供匹配本机架构的 rill-xray-agent-install-<triple> 及其外部可信摘要' >&2
    exit 64
fi
HELPER_SHA=${RILL_XRAY_AGENT_HELPER_SHA256:-}
[[ "$HELPER_SHA" =~ ^[0-9a-f]{64}$ ]] || {
    echo 'RILL_XRAY_AGENT_HELPER_SHA256 必须由外部可信 pin 提供（不得取自本次要校验的 bundle）' >&2
    exit 64
}
# The helper must be a real regular file, never a symlink: a symlink could be
# repointed between the digest check and exec. It must also not be writable by
# group/other, otherwise an unprivileged writer could swap its bytes.
[[ -f "$HELPER" && ! -L "$HELPER" ]] || { echo 'native bootstrap helper 必须是普通文件（拒绝符号链接）' >&2; exit 65; }
helper_mode=$(stat -c %a "$HELPER" 2>/dev/null || echo '')
if [[ -n "$helper_mode" ]] && (( 8#$helper_mode & 8#022 )); then
    echo 'native bootstrap helper 不得对 group/other 可写' >&2
    exit 65
fi
[[ -x "$HELPER" ]] || { echo 'native bootstrap helper 不可执行' >&2; exit 65; }
helper_sha=$(sha256sum "$HELPER" | awk '{print $1}')
[[ "$helper_sha" == "$HELPER_SHA" ]] || { echo 'native bootstrap helper SHA-256 不匹配' >&2; exit 65; }

if ! mkdir -p "$TMP/tree" || ! chmod 700 "$TMP/tree"; then
    echo '无法创建 Rill 私有解包目录' >&2
    exit 66
fi
# Re-check the digest of the exact path we are about to execute.
[[ "$(sha256sum "$HELPER" | awk '{print $1}')" == "$HELPER_SHA" ]] || {
    echo 'native bootstrap helper SHA-256 在执行前复核失败' >&2
    exit 65
}
"$HELPER" bundle --file "$BUNDLE" --sha256 "$EXPECTED_SHA256" --extract "$TMP/tree"
bash "$TMP/tree/scripts/rill_xray_agent_install.sh" "$@"
