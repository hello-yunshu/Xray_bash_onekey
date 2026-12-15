#!/usr/bin/env bash
set -euo pipefail
TMP=$(mktemp -d /tmp/rill-xray-agent.XXXXXX)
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

# The bundle is only extracted after every member is proven to be an expected
# regular file. Path escape, absolute paths, duplicates, symlinks/devices and
# unknown members are rejected before any byte lands on the host filesystem.
python3 - "$BUNDLE" <<'PY'
import sys
import tarfile
from pathlib import PurePosixPath

TRIPLES = {'x86_64-linux-musl', 'aarch64-linux-musl', 'arm-linux-musleabihf'}
ENTRYPOINTS = {
    'rill-xray-agent-agent', 'rill-xray-agent-auto-evaluate',
    'rill-xray-agent-root-policy', 'rill-xray-agent-runtime',
}
TOP_TOPS = {'rill_payload', 'scripts', 'systemd'}


def fail(message):
    print(f'Rill bundle 内容校验失败: {message}', file=sys.stderr)
    raise SystemExit(65)


def check(name):
    if name.startswith('/'):
        fail(f'absolute member {name}')
    parts = PurePosixPath(name).parts
    if not parts or any(part in ('..', '') for part in parts):
        fail(f'unsafe member path {name}')
    top = parts[0]
    if top in TOP_TOPS:
        return
    if top != 'assets':
        fail(f'unexpected top-level member {name}')
    # assets only carries the whitelisted native payloads.
    if len(parts) < 4 or parts[1] != 'zig' or parts[2] not in TRIPLES:
        fail(f'unexpected asset member {name}')
    rest = '/'.join(parts[3:])
    if rest in ('manifest.json', 'SHA256SUMS'):
        return
    if rest.startswith('bin/') and rest[len('bin/'):] in ENTRYPOINTS:
        return
    fail(f'unexpected native payload member {name}')


with tarfile.open(sys.argv[1], mode='r:gz') as tar:
    seen = set()
    for member in tar.getmembers():
        if not member.isfile():
            fail(f'non-regular member {member.name}')
        if member.name in seen:
            fail(f'duplicate member {member.name}')
        seen.add(member.name)
        check(member.name)
    if 'scripts/rill_xray_agent_install.sh' not in seen:
        fail('installer script missing')
    if 'scripts/native_payload_check.py' not in seen:
        fail('native payload validator missing')
PY

mkdir "$TMP/tree"
tar -xzf "$BUNDLE" -C "$TMP/tree" --no-same-owner --no-same-permissions
bash "$TMP/tree/scripts/rill_xray_agent_install.sh" "$@"
