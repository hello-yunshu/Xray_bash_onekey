#!/usr/bin/env bash
# Current Xray bootstrap -> current Xray bundled asset delivery regression
# (R6 targeted smoke, CI-safe equivalent of the Docker qualification).
#
# Proves the REAL delivery pair consumable by a host:
#   scripts/rill_xray_agent_bootstrap.sh
#     + assets/rill-xray-agent-xray-bundle.tar.gz
# bootstrap performs SHA-256 verification, tar extraction, root-member
# validation, then invokes the REAL installer (staged via DESTDIR, so no
# systemd PID1 lifecycle is required here -- that was covered by R5).
#
# Run: bash .github/test/test_rill_bootstrap_delivery.sh

set -uo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
BOOTSTRAP="${REPO_DIR}/scripts/rill_xray_agent_bootstrap.sh"
ASSET="${REPO_DIR}/assets/rill-xray-agent-xray-bundle.tar.gz"

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); printf '  PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL: %s\n' "$1"; }

TMP_ROOT=$(mktemp -d)
trap 'rm -rf "${TMP_ROOT}"' EXIT

[[ -f "${BOOTSTRAP}" ]]  || { echo "missing ${BOOTSTRAP}"; exit 99; }
[[ -f "${ASSET}" ]]      || { echo "missing ${ASSET}";   exit 99; }

ACTUAL=$(sha256sum "${ASSET}" | awk '{print $1}')
if grep -q 'RILL_XRAY_AGENT_BUNDLE_FILE' "${BOOTSTRAP}" \
    && grep -q 'RILL_XRAY_AGENT_BUNDLE_URL' "${BOOTSTRAP}" \
    && grep -q 'RILL_XRAY_AGENT_BUNDLE_SHA256' "${BOOTSTRAP}" \
    && ! grep -q 'rill-xray-agent/main' "${BOOTSTRAP}"; then
    ok "bootstrap requires explicit bundle file/URL plus SHA-256 (${ACTUAL})"
else
    bad "bootstrap does not enforce explicit immutable bundle contract"
fi

# D03: the native bootstrap requires an independently pinned helper. This is a
# delivery/functional harness, so the helper is taken from the payload that is
# already on the test host; production callers must use the Release asset pin
# (never a helper derived from the bundle they are about to trust).
HELPER_DIR="${TMP_ROOT}/helper"
mkdir -p "${HELPER_DIR}"
tar -xzf "${ASSET}" -C "${HELPER_DIR}" assets/zig/x86_64-linux-musl/bin/rill-xray-agent-install
HELPER="${HELPER_DIR}/assets/zig/x86_64-linux-musl/bin/rill-xray-agent-install"
HELPER_SHA=$(sha256sum "${HELPER}" | awk '{print $1}')

# Fail-closed proof: without an external helper pin the native bootstrap must
# refuse the bundle instead of extracting it.
if env RILL_XRAY_AGENT_BUNDLE_FILE="${ASSET}" RILL_XRAY_AGENT_BUNDLE_SHA256="${ACTUAL}" \
    DESTDIR="${TMP_ROOT}/no-helper" bash "${BOOTSTRAP}" >/dev/null 2>&1; then
    bad "bootstrap accepted a bundle without an external helper pin"
else
    ok "bootstrap fails closed without an external helper pin"
fi
if env RILL_XRAY_AGENT_BUNDLE_FILE="${ASSET}" RILL_XRAY_AGENT_BUNDLE_SHA256="${ACTUAL}" \
    RILL_XRAY_AGENT_HELPER_FILE="${HELPER}" RILL_XRAY_AGENT_HELPER_SHA256="${HELPER_SHA%?}0" \
    DESTDIR="${TMP_ROOT}/bad-helper" bash "${BOOTSTRAP}" >/dev/null 2>&1; then
    bad "bootstrap accepted a helper with the wrong pinned SHA-256"
else
    ok "bootstrap rejects a helper whose SHA-256 does not match the pin"
fi

# R1/R2: the alias RILL_XRAY_AGENT_INSTALL_HELPER must never bypass the pin,
# and it may never name a different file than the verified helper (otherwise a
# caller could verify A and execute B).
if env RILL_XRAY_AGENT_BUNDLE_FILE="${ASSET}" RILL_XRAY_AGENT_BUNDLE_SHA256="${ACTUAL}" \
    RILL_XRAY_AGENT_INSTALL_HELPER="${HELPER}" \
    DESTDIR="${TMP_ROOT}/alias-no-pin" bash "${BOOTSTRAP}" >/dev/null 2>&1; then
    bad "bootstrap accepted an alias helper without an external pin"
else
    ok "bootstrap rejects INSTALL_HELPER without an external pin"
fi
CP_HELPER="${TMP_ROOT}/other-helper"
cp "${HELPER}" "${CP_HELPER}"
chmod 755 "${CP_HELPER}"
if env RILL_XRAY_AGENT_BUNDLE_FILE="${ASSET}" RILL_XRAY_AGENT_BUNDLE_SHA256="${ACTUAL}" \
    RILL_XRAY_AGENT_HELPER_FILE="${HELPER}" RILL_XRAY_AGENT_HELPER_SHA256="${HELPER_SHA}" \
    RILL_XRAY_AGENT_INSTALL_HELPER="${CP_HELPER}" \
    DESTDIR="${TMP_ROOT}/alias-conflict" bash "${BOOTSTRAP}" >/dev/null 2>&1; then
    bad "bootstrap accepted conflicting helper/alias paths"
else
    ok "bootstrap rejects a helper alias that names a different file"
fi

export RILL_XRAY_AGENT_BUNDLE_FILE="${ASSET}"
export RILL_XRAY_AGENT_HELPER_FILE="${HELPER}"
export RILL_XRAY_AGENT_HELPER_SHA256="${HELPER_SHA}"
export DESTDIR="${TMP_ROOT}/stage"

run_bootstrap_root() {
    env RILL_XRAY_AGENT_BUNDLE_FILE="${ASSET}" \
        RILL_XRAY_AGENT_HELPER_FILE="${HELPER}" \
        RILL_XRAY_AGENT_HELPER_SHA256="${HELPER_SHA}" \
        DESTDIR="${TMP_ROOT}/stage" bash "${BOOTSTRAP}"
}

if ! OUT=$(RILL_XRAY_AGENT_BUNDLE_SHA256="${ACTUAL}" run_bootstrap_root 2>&1); then
    bad "bootstrap execution failed"
    echo "${OUT}"
else
    ok "bootstrap execution exit 0"
fi
echo "${OUT}" | grep -q "Rill Xray AI 运维助手已暂存安装到" \
    && ok "installer staged install completed" \
    || bad "installer staged install marker missing"
unset RILL_XRAY_AGENT_BUNDLE_FILE RILL_XRAY_AGENT_HELPER_FILE RILL_XRAY_AGENT_HELPER_SHA256 DESTDIR
if [[ -f "${TMP_ROOT}/stage/etc/rill-xray-agent/config.json" ]]; then
    chmod -R a+rX "${TMP_ROOT}/stage" 2>/dev/null || true
fi

STAGE="${TMP_ROOT}/stage"
for p in \
    "${STAGE}/etc/rill-xray-agent/config.json" \
    "${STAGE}/opt/rill-xray-agent/bin/rill-xray-agent" \
    "${STAGE}/opt/rill-xray-agent/bin/rill-xray-agent-agent" \
    "${STAGE}/opt/rill-xray-agent/bin/rill-xray-agent-runtime" \
    "${STAGE}/etc/rill-xray-agent/scripts/rill_xray_agent_manager.sh" \
    "${STAGE}/etc/systemd/system/rill-xray-agent-runtime.service" \
    "${STAGE}/etc/systemd/system/rill-xray-agent-agent.service" \
    ; do
    if [[ -f "${p}" ]]; then
        ok "artifact present: ${p#${STAGE}/}"
    else
        bad "artifact missing: ${p#${STAGE}/}"
    fi
done

if python3 - "${STAGE}/etc/rill-xray-agent/config.json" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
wants = {"mode": "observe-only", "routeAssistEnabled": False,
         "boundedAutoAllowed": False, "localOnly": True}
for k, v in wants.items():
    if cfg.get(k) != v:
        raise SystemExit(f"config {k}={cfg.get(k)} want {v}")
PY
then
    ok "default config invariants (mode/routeAssist/boundedAuto/localOnly)"
else
    bad "default config invariants"
fi

# Exercise the exact immutable-Release path that failed in production. The
# current bundle intentionally carries the real installer but not Xray's
# bootstrap wrapper, so reconciliation must safely use the compatibility path
# and preserve upgrade mode/config.
if tar -tzf "${ASSET}" | grep -qx 'scripts/rill_xray_agent_bootstrap.sh'; then
    bad "fixture unexpectedly contains the bootstrap wrapper; fallback is not exercised"
else
    ok "Release bundle has no bootstrap wrapper (legacy layout reproduced)"
fi
export _TEST_MODE=1
# shellcheck source=/dev/null
source "${REPO_DIR}/install.sh" >/dev/null 2>&1 || true
# Last legacy release. From 3.3.7 onward the separate native helper is mandatory.
LEGACY_VERSION=3.3.6
BAD_SHA="0${ACTUAL#?}"
if [[ "$BAD_SHA" == "$ACTUAL" ]]; then BAD_SHA="1${ACTUAL#?}"; fi
printf '%s\n' 'stale canonical code' > "${STAGE}/opt/rill-xray-agent/bin/stale-from-old-release"
jq '.mode = "safe-disabled"' "${STAGE}/etc/rill-xray-agent/config.json" > "${TMP_ROOT}/config.json"
mv "${TMP_ROOT}/config.json" "${STAGE}/etc/rill-xray-agent/config.json"
if DESTDIR="${STAGE}" rxa_release_bundle_install "${LEGACY_VERSION}" --upgrade "${ASSET}" "${ACTUAL}" >/dev/null 2>&1; then
    ok "Release reconciliation upgrades through the installer fallback"
else
    bad "Release reconciliation fallback upgrade failed"
fi
[[ ! -e "${STAGE}/opt/rill-xray-agent/bin/stale-from-old-release" ]] \
    && ok "fallback upgrade replaces stale canonical payload" \
    || bad "fallback upgrade left stale canonical payload"
if [[ "$(jq -r '.mode' "${STAGE}/etc/rill-xray-agent/config.json")" == safe-disabled ]]; then
    ok "fallback upgrade preserves safe-disabled mode"
else
    bad "fallback upgrade changed safe-disabled mode"
fi

# Exercise the first native release offline with the explicit helper pin.
stale="${STAGE}/opt/rill-xray-agent/bin/stale-before-native"
printf '%s\n' 'stale canonical code' > "$stale"
if DESTDIR="${STAGE}" rxa_release_bundle_install 3.3.7 --upgrade "${ASSET}" "${ACTUAL}" "${HELPER}" "${HELPER_SHA}"; then
    ok "native Release reconciliation upgrades with a pinned helper"
else
    bad "native Release reconciliation failed"
fi
[[ ! -e "$stale" ]] && ok "native upgrade replaces stale payload" || bad "native upgrade left stale payload"
[[ "$(jq -r '.mode' "${STAGE}/etc/rill-xray-agent/config.json")" == safe-disabled ]] \
    && ok "native upgrade preserves safe-disabled mode" \
    || bad "native upgrade changed safe-disabled mode"

# The compatibility branch must retain the outer checksum boundary.
if DESTDIR="${TMP_ROOT}/bad-sha" rxa_release_bundle_install "${LEGACY_VERSION}" --upgrade "${ASSET}" "${BAD_SHA}" >/dev/null 2>&1; then
    bad "fallback accepted a bundle with the wrong expected SHA-256"
else
    ok "fallback rejects a bundle with the wrong expected SHA-256"
fi

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" == 0 ]]
