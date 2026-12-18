#!/usr/bin/env bash
# R3 regression: an offline Rill kit that lost its bundle must fail closed
# instead of silently falling back to the Release channel.
#
# Reported defect: a checkout still carried the Canonical Pin v2, the local
# bundle was deleted, and the upgrade entry routed into the 3.3.6 legacy
# Release. Nothing proved the download actually happened, so the old
# installer could run over a native deployment.
#
# Contract under test:
#   * a local kit (checkout / transferred offline kit) missing its bundle,
#     Pin, digest or architecture material stops before ANY network access
#     and names the missing path plus the target architecture;
#   * a complete kit installs with zero downloads;
#   * a genuinely standalone online script keeps the historical Release path;
#   * reconciliation never downgrades an installed native payload to the
#     legacy Release of the same shell version.
#
# Run: bash .github/test/test_rill_offline_missing_bundle.sh

set -uo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
ASSET="${REPO_DIR}/assets/rill-xray-agent-xray-bundle.tar.gz"
PIN="${REPO_DIR}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); printf '  PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL: %s\n' "$1"; }

TMP_ROOT=$(mktemp -d)
trap 'rm -rf "${TMP_ROOT}"' EXIT

[[ -f "${ASSET}" ]] || { echo "missing ${ASSET}"; exit 99; }
[[ -f "${PIN}" ]]   || { echo "missing ${PIN}"; exit 99; }
command -v jq >/dev/null 2>&1 || { echo "jq is required"; exit 99; }

HOST_TRIPLE=x86_64-linux-musl
[[ "$(uname -m)" == "aarch64" || "$(uname -m)" == "arm64" ]] && HOST_TRIPLE=aarch64-linux-musl
[[ "$(uname -m)" == armv7* ]] && HOST_TRIPLE=arm-linux-musleabihf

MARK="${TMP_ROOT}/forbidden-calls"
: >"${MARK}"

# --- fixtures --------------------------------------------------------------
new_kit() { # dir
    local dir=$1
    mkdir -p "${dir}/scripts" "${dir}/assets" "${dir}/repository_files/rill_integration"
    cp "${REPO_DIR}/install.sh" "${dir}/install.sh"
    cp "${REPO_DIR}/scripts/rill_xray_agent_bootstrap.sh" "${dir}/scripts/"
    cp "${ASSET}" "${dir}/assets/rill-xray-agent-xray-bundle.tar.gz"
    cp "${PIN}" "${dir}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
}

sentinel_dir() { # destdir -> pre-existing native installation that must survive
    mkdir -p "$1/opt/rill-xray-agent/bin/native" "$1/etc/rill-xray-agent"
    printf '%s\n' 'previous-native' >"$1/opt/rill-xray-agent/bin/rill-xray-agent"
    printf '%s\n' 'previous-native-runtime' >"$1/opt/rill-xray-agent/bin/native/rill-xray-agent-runtime"
    chmod 755 "$1/opt/rill-xray-agent/bin/rill-xray-agent"
    chmod 755 "$1/opt/rill-xray-agent/bin/native/rill-xray-agent-runtime"
    printf '%s\n' '{"implementation":"zig","schemaVersion":2}' \
        >"$1/etc/rill-xray-agent/implementation.json"
    printf '%s\n' '{"mode":"safe-disabled"}' >"$1/etc/rill-xray-agent/config.json"
}

assert_sentinel() { # label destdir
    local label=$1 dest=$2
    if [[ "$(cat "${dest}/opt/rill-xray-agent/bin/rill-xray-agent" 2>/dev/null)" == "previous-native" ]] &&
       [[ "$(cat "${dest}/opt/rill-xray-agent/bin/native/rill-xray-agent-runtime" 2>/dev/null)" == "previous-native-runtime" ]] &&
       [[ "$(cat "${dest}/etc/rill-xray-agent/config.json" 2>/dev/null)" == '{"mode":"safe-disabled"}' ]]; then
        ok "${label}: previous native installation and configuration preserved"
    else
        bad "${label}: previous installation or configuration was modified"
    fi
}

run_bootstrap() { # kit destdir [env pairs...]
    local kit=$1 destdir=$2
    shift 2
    (
        export _TEST_MODE=1 DESTDIR="${destdir}"
        local kv
        for kv in "$@"; do export "${kv?}"; done
        curl() { echo "curl $*" >>"${MARK}"; return 1; }
        # Record unpack attempts but keep the real tar: the trusted path
        # extracts the pinned helper member from the verified bundle.
        tar()  { echo "tar $*" >>"${MARK}"; command tar "$@"; }
        # shellcheck source=/dev/null
        source "${kit}/install.sh" >/dev/null 2>&1
        rxa_install_bootstrap
    ) 2>&1
}

# --- 1. checkout with the Pin but without the bundle -----------------------
KIT_NOBUNDLE="${TMP_ROOT}/kit-nobundle"
new_kit "${KIT_NOBUNDLE}"
rm -f "${KIT_NOBUNDLE}/assets/rill-xray-agent-xray-bundle.tar.gz"
D="${TMP_ROOT}/dest-nobundle"; sentinel_dir "${D}"
: >"${MARK}"
out=$(run_bootstrap "${KIT_NOBUNDLE}" "${D}"); rc=$?
[[ ${rc} -ne 0 ]] && ok "missing bundle in a local kit: refused (rc=${rc})" \
    || bad "missing bundle in a local kit was accepted"
grep -q '离线 Rill 套件缺少安装包' <<<"${out}" \
    && ok "missing bundle: diagnostic names the defect" \
    || bad "missing bundle: no kit diagnostic: ${out}"
grep -q "${HOST_TRIPLE}" <<<"${out}" \
    && ok "missing bundle: diagnostic reports the target architecture" \
    || bad "missing bundle: architecture not reported: ${out}"
[[ ! -s "${MARK}" ]] \
    && ok "missing bundle: no download or unpack attempted" \
    || bad "missing bundle reached the network or tar: $(cat "${MARK}")"
assert_sentinel "missing bundle" "${D}"

# --- 2. tampered bundle: refused with zero downloads ----------------------
KIT_TAMPER="${TMP_ROOT}/kit-tamper"
new_kit "${KIT_TAMPER}"
printf 'x' >>"${KIT_TAMPER}/assets/rill-xray-agent-xray-bundle.tar.gz"
D="${TMP_ROOT}/dest-tamper"; sentinel_dir "${D}"
: >"${MARK}"
out=$(run_bootstrap "${KIT_TAMPER}" "${D}"); rc=$?
[[ ${rc} -ne 0 ]] && ok "tampered bundle: refused (rc=${rc})" || bad "tampered bundle accepted"
[[ ! -s "${MARK}" ]] && ok "tampered bundle: no download attempted" \
    || bad "tampered bundle reached the network: $(cat "${MARK}")"
assert_sentinel "tampered bundle" "${D}"

# --- 3. complete kit: installs with zero downloads ------------------------
KIT_OK="${TMP_ROOT}/kit-ok"
new_kit "${KIT_OK}"
D="${TMP_ROOT}/dest-ok"; sentinel_dir "${D}"
: >"${MARK}"
out=$(run_bootstrap "${KIT_OK}" "${D}"); rc=$?
[[ ${rc} -eq 0 ]] && ok "complete kit installs (rc=0)" || bad "complete kit failed: ${out}"
! grep -q '^curl' "${MARK}" && ok "complete kit: zero downloads" \
    || bad "complete kit reached the network: $(cat "${MARK}")"

# --- 4. explicit bundle path outside assets/ ------------------------------
KIT_EXPLICIT="${TMP_ROOT}/kit-explicit"
new_kit "${KIT_EXPLICIT}"
mv "${KIT_EXPLICIT}/assets/rill-xray-agent-xray-bundle.tar.gz" "${TMP_ROOT}/explicit-bundle.tar.gz"
D="${TMP_ROOT}/dest-explicit"; sentinel_dir "${D}"
: >"${MARK}"
out=$(run_bootstrap "${KIT_EXPLICIT}" "${D}" \
    "RILL_XRAY_AGENT_BUNDLE_FILE=${TMP_ROOT}/explicit-bundle.tar.gz"); rc=$?
[[ ${rc} -eq 0 ]] && ok "explicit RILL_XRAY_AGENT_BUNDLE_FILE installs (rc=0)" \
    || bad "explicit offline bundle failed: ${out}"
! grep -q '^curl' "${MARK}" && ok "explicit offline bundle: zero downloads" \
    || bad "explicit offline bundle reached the network: $(cat "${MARK}")"

# --- 5. standalone online script keeps the Release path -------------------
STANDALONE="${TMP_ROOT}/standalone"
mkdir -p "${STANDALONE}"
cp "${REPO_DIR}/install.sh" "${STANDALONE}/install.sh"
D="${TMP_ROOT}/dest-online"; sentinel_dir "${D}"
: >"${MARK}"
out=$(run_bootstrap "${STANDALONE}" "${D}"); rc=$?
[[ ${rc} -ne 0 ]] && ok "standalone script still exits non-zero when the Release is unreachable" \
    || bad "standalone script unexpectedly succeeded"
[[ -s "${MARK}" ]] \
    && ok "standalone script keeps the online Release path (download attempted)" \
    || bad "standalone script was blocked from the Release path"
assert_sentinel "standalone script" "${D}"

# --- 6. reconciliation never downgrades a native install -----------------
REC_NATIVE_KIT="${TMP_ROOT}/kit-reconcile"
new_kit "${REC_NATIVE_KIT}"
D="${TMP_ROOT}/dest-rec-native"; sentinel_dir "${D}"
: >"${MARK}"
rec_out=$(
    (
        export _TEST_MODE=1 DESTDIR="${D}"
        curl() { echo "curl $*" >>"${MARK}"; return 1; }
        # Record unpack attempts but keep the real tar: the trusted path
        # extracts the pinned helper member from the verified bundle.
        tar()  { echo "tar $*" >>"${MARK}"; command tar "$@"; }
        # shellcheck source=/dev/null
        source "${REC_NATIVE_KIT}/install.sh" >/dev/null 2>&1
        rxa_reconcile_release "3.3.6"
    ) 2>&1
); rec_rc=$?
[[ ${rec_rc} -eq 0 ]] && ok "native install: legacy reconciliation returns success" \
    || bad "native install: reconciliation failed: ${rec_out}"
! grep -q '^curl' "${MARK}" && ok "native install: legacy reconciliation performs zero downloads" \
    || bad "native install reached the legacy Release: $(cat "${MARK}")"
grep -q '不执行在线降级' <<<"${rec_out}" \
    && ok "native install: downgrade refusal is reported" \
    || bad "native install: no downgrade diagnostic: ${rec_out}"
assert_sentinel "native reconcile" "${D}"

# --- 7. legacy installs keep the historical reconciliation path ----------
D="${TMP_ROOT}/dest-rec-legacy"
mkdir -p "${D}/opt/rill-xray-agent/bin" "${D}/etc/rill-xray-agent"
printf '%s\n' 'previous-legacy' >"${D}/opt/rill-xray-agent/bin/rill-xray-agent"
chmod 755 "${D}/opt/rill-xray-agent/bin/rill-xray-agent"
: >"${MARK}"
legacy_out=$(
    (
        export _TEST_MODE=1 DESTDIR="${D}"
        curl() { echo "curl $*" >>"${MARK}"; return 1; }
        # Record unpack attempts but keep the real tar: the trusted path
        # extracts the pinned helper member from the verified bundle.
        tar()  { echo "tar $*" >>"${MARK}"; command tar "$@"; }
        # shellcheck source=/dev/null
        source "${REC_NATIVE_KIT}/install.sh" >/dev/null 2>&1
        rxa_reconcile_release "3.3.6"
    ) 2>&1
); legacy_rc=$?
[[ ${legacy_rc} -ne 0 ]] && ok "legacy install: unreachable Release still fails closed" \
    || bad "legacy install: reconciliation unexpectedly succeeded"
[[ -s "${MARK}" ]] \
    && ok "legacy install: historical Release reconciliation still runs" \
    || bad "legacy install: Release reconciliation was blocked: ${legacy_out}"

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" == 0 ]]
