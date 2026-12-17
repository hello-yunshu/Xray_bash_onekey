#!/usr/bin/env bash
# R1 regression: a clean checkout must be able to install the native payload
# with no pre-set environment variables, and every failure mode must be refused
# before any untrusted byte is executed.
#
# Trust model under test:
#   * expected bundle digest  ->  Canonical Pin v2 (trusted checkout) or an
#                                 explicit caller pin; never the bundle itself
#   * executable helper       ->  member of the pin-verified bundle, digest
#                                 checked against the pin before execution
#   * failures                ->  refuse, keep the previous installation and
#                                 configuration untouched
#
# Run: bash .github/test/test_rill_local_checkout_trust.sh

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

BUNDLE_SHA=$(sha256sum "${ASSET}" | awk '{print $1}')
HOST_TRIPLE=x86_64-linux-musl
[[ "$(uname -m)" == "aarch64" || "$(uname -m)" == "arm64" ]] && HOST_TRIPLE=aarch64-linux-musl
[[ "$(uname -m)" == armv7* ]] && HOST_TRIPLE=arm-linux-musleabihf
HOST_HELPER_SHA=$(jq -r --arg t "${HOST_TRIPLE}" '.nativeHelpers[$t].sha256' "${PIN}")

# --- 0. static: the frozen bundle really carries the pinned helpers --------
if [[ "$(jq -r '.bundleSha256' "${PIN}")" == "${BUNDLE_SHA}" ]]; then
    ok "checkout bundle matches the Canonical Pin bundleSha256"
else
    bad "checkout bundle does not match the Canonical Pin bundleSha256"
fi
for triple in $(jq -r '.nativeHelpers | keys[]' "${PIN}"); do
    asset=$(jq -r --arg t "${triple}" '.nativeHelpers[$t].asset' "${PIN}")
    want=$(jq -r --arg t "${triple}" '.nativeHelpers[$t].sha256' "${PIN}")
    [[ "${asset}" == "rill-xray-agent-install-${triple}" ]] \
        && ok "${triple}: pinned asset name is canonical (${asset})" \
        || bad "${triple}: unexpected pinned asset name (${asset})"
    if got=$(tar -xzOf "${ASSET}" "assets/zig/${triple}/bin/rill-xray-agent-install" 2>/dev/null | sha256sum | awk '{print $1}'); then
        [[ "${got}" == "${want}" ]] \
            && ok "${triple}: frozen helper bytes match the pin (${want:0:12})" \
            || bad "${triple}: frozen helper digest ${got} != pin ${want}"
    else
        bad "${triple}: frozen bundle carries no helper member"
    fi
done

# --- fixtures --------------------------------------------------------------
new_checkout() { # dir
    local dir=$1
    mkdir -p "${dir}/scripts" "${dir}/assets" "${dir}/repository_files/rill_integration"
    cp "${REPO_DIR}/install.sh" "${dir}/install.sh"
    cp "${REPO_DIR}/scripts/rill_xray_agent_bootstrap.sh" "${dir}/scripts/"
    cp "${ASSET}" "${dir}/assets/rill-xray-agent-xray-bundle.tar.gz"
    cp "${PIN}" "${dir}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
}

run_install() { # checkout destdir  (no extra environment at all)
    local checkout=$1 destdir=$2
    (
        export _TEST_MODE=1 DESTDIR="${destdir}"
        # shellcheck source=/dev/null
        source "${checkout}/install.sh" >/dev/null 2>&1
        rxa_install_bootstrap
    )
}

sentinel_dir() { # destdir -> pre-existing installation that must survive
    mkdir -p "$1/opt/rill-xray-agent/bin" "$1/etc/rill-xray-agent/scripts"
    printf '%s\n' 'previous-release' >"$1/opt/rill-xray-agent/bin/rill-xray-agent"
    chmod 755 "$1/opt/rill-xray-agent/bin/rill-xray-agent"
    printf '%s\n' '{"mode":"safe-disabled"}' >"$1/etc/rill-xray-agent/config.json"
}

assert_sentinel() { # label destdir
    local label=$1 dest=$2
    if [[ "$(cat "${dest}/opt/rill-xray-agent/bin/rill-xray-agent" 2>/dev/null)" == "previous-release" ]] &&
       [[ "$(cat "${dest}/etc/rill-xray-agent/config.json" 2>/dev/null)" == '{"mode":"safe-disabled"}' ]]; then
        ok "${label}: previous installation and configuration preserved"
    else
        bad "${label}: previous installation or configuration was modified"
    fi
}

# --- 1. clean checkout, no pre-set variables ------------------------------
CO_OK="${TMP_ROOT}/checkout-ok"
new_checkout "${CO_OK}"
DEST_OK="${TMP_ROOT}/dest-ok"
sentinel_dir "${DEST_OK}"
# No curl/tar may be needed for the local path: record any attempt.
MARK="${TMP_ROOT}/network"
: >"${MARK}"
if out=$(
    (
        export _TEST_MODE=1 DESTDIR="${DEST_OK}"
        curl() { echo "curl $*" >>"${MARK}"; return 1; }
        # shellcheck source=/dev/null
        source "${CO_OK}/install.sh" >/dev/null 2>&1
        rxa_install_bootstrap
    ) 2>&1
); then
    ok "clean checkout installs without any pre-set environment variable"
else
    bad "clean checkout install failed: ${out}"
fi
grep -q "使用已校验的 native helper：rill-xray-agent-install-${HOST_TRIPLE}" <<<"${out}" \
    && ok "install reports the pinned helper for ${HOST_TRIPLE}" \
    || bad "install did not report the pinned helper: ${out}"
grep -q "${HOST_HELPER_SHA}" <<<"${out}" \
    && ok "reported helper digest is the Canonical Pin digest" \
    || bad "reported helper digest is not pinned"
[[ ! -s "${MARK}" ]] \
    && ok "local install performs no download" \
    || bad "local install attempted a download: $(cat "${MARK}")"
for p in \
    opt/rill-xray-agent/bin/rill-xray-agent \
    opt/rill-xray-agent/bin/rill-xray-agent-runtime \
    opt/rill-xray-agent/bin/rill-xray-agent-observer \
    etc/rill-xray-agent/scripts/rill_xray_agent_install.sh \
    ; do
    [[ -f "${DEST_OK}/${p}" ]] && ok "installed artifact: ${p}" || bad "missing artifact: ${p}"
done
[[ "$(cat "${DEST_OK}/etc/rill-xray-agent/config.json")" == '{"mode":"safe-disabled"}' ]] \
    && ok "reinstall preserves the existing configuration" \
    || bad "reinstall overwrote the existing configuration"

# --- 2. negative matrix ---------------------------------------------------
neg_case() { # label needle checkout destdir [env pairs...]
    local label=$1 needle=$2 checkout=$3 destdir=$4
    shift 4
    local out rc
    out=$(
        (
            export _TEST_MODE=1 DESTDIR="${destdir}"
            local kv
            for kv in "$@"; do export "${kv?}"; done
            # shellcheck source=/dev/null
            source "${checkout}/install.sh" >/dev/null 2>&1
            rxa_install_bootstrap
        ) 2>&1
    )
    rc=$?
    if [[ ${rc} -ne 0 ]]; then
        ok "${label}: refused (rc=${rc})"
    else
        bad "${label}: installation unexpectedly succeeded"
    fi
    if grep -q "${needle}" <<<"${out}"; then
        ok "${label}: diagnostic mentions '${needle}'"
    else
        bad "${label}: missing diagnostic '${needle}': ${out}"
    fi
    assert_sentinel "${label}" "${destdir}"
}

# 2a. tampered bundle
CO_TAMPER="${TMP_ROOT}/checkout-tamper"
new_checkout "${CO_TAMPER}"
printf 'x' >>"${CO_TAMPER}/assets/rill-xray-agent-xray-bundle.tar.gz"
D="${TMP_ROOT}/dest-tamper"; sentinel_dir "${D}"
neg_case "tampered bundle" "bundle 与可信摘要不一致" "${CO_TAMPER}" "${D}"

# 2b. checkout without the Canonical Pin and without an explicit pin
CO_NOPIN="${TMP_ROOT}/checkout-nopin"
new_checkout "${CO_NOPIN}"
rm -f "${CO_NOPIN}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
D="${TMP_ROOT}/dest-nopin"; sentinel_dir "${D}"
neg_case "missing pin" "缺少可信的 Rill bundle 摘要" "${CO_NOPIN}" "${D}"

# 2c. pin whose helper digest does not match the bundle member
CO_BADSHA="${TMP_ROOT}/checkout-badsha"
new_checkout "${CO_BADSHA}"
jq --arg t "${HOST_TRIPLE}" '.nativeHelpers[$t].sha256 = ("0" * 64)' \
    "${CO_BADSHA}/repository_files/rill_integration/RILL_CANONICAL_PIN.json" \
    >"${TMP_ROOT}/pin.json"
mv "${TMP_ROOT}/pin.json" "${CO_BADSHA}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
D="${TMP_ROOT}/dest-badsha"; sentinel_dir "${D}"
neg_case "helper digest mismatch" "helper 的摘要与 Canonical Pin 不一致" "${CO_BADSHA}" "${D}"

# 2d. pin without this architecture
CO_NOARCH="${TMP_ROOT}/checkout-noarch"
new_checkout "${CO_NOARCH}"
jq --arg t "${HOST_TRIPLE}" 'del(.nativeHelpers[$t])' \
    "${CO_NOARCH}/repository_files/rill_integration/RILL_CANONICAL_PIN.json" >"${TMP_ROOT}/pin.json"
mv "${TMP_ROOT}/pin.json" "${CO_NOARCH}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
D="${TMP_ROOT}/dest-noarch"; sentinel_dir "${D}"
neg_case "pin without this architecture" "Canonical Pin 缺少当前架构" "${CO_NOARCH}" "${D}"

# 2e. bundle that simply does not carry the helper member
CO_NOMEMBER="${TMP_ROOT}/checkout-nomember"
new_checkout "${CO_NOMEMBER}"
mkdir -p "${TMP_ROOT}/member-tree/scripts"
printf '%s\n' '#!/usr/bin/env bash' 'echo must-not-run' >"${TMP_ROOT}/member-tree/scripts/rill_xray_agent_install.sh"
tar -czf "${CO_NOMEMBER}/assets/rill-xray-agent-xray-bundle.tar.gz" -C "${TMP_ROOT}/member-tree" scripts
NEW_SHA=$(sha256sum "${CO_NOMEMBER}/assets/rill-xray-agent-xray-bundle.tar.gz" | awk '{print $1}')
jq --arg s "${NEW_SHA}" '.bundleSha256 = $s' \
    "${CO_NOMEMBER}/repository_files/rill_integration/RILL_CANONICAL_PIN.json" >"${TMP_ROOT}/pin.json"
mv "${TMP_ROOT}/pin.json" "${CO_NOMEMBER}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
D="${TMP_ROOT}/dest-nomember"; sentinel_dir "${D}"
neg_case "bundle without helper member" "不包含 ${HOST_TRIPLE} 的 helper" "${CO_NOMEMBER}" "${D}"

# 2f. unknown architecture
D="${TMP_ROOT}/dest-arch"; sentinel_dir "${D}"
out=$(
    (
        export _TEST_MODE=1 DESTDIR="${D}"
        # shellcheck source=/dev/null
        source "${CO_OK}/install.sh" >/dev/null 2>&1
        uname() { printf 'riscv64\n'; }
        rxa_install_bootstrap
    ) 2>&1
)
rc=$?
[[ ${rc} -ne 0 ]] && ok "unknown architecture: refused (rc=${rc})" || bad "unknown architecture accepted"
grep -q '不支持的 CPU 架构' <<<"${out}" && ok "unknown architecture: diagnostic lists supported architectures" \
    || bad "unknown architecture: missing diagnostic: ${out}"
assert_sentinel "unknown architecture" "${D}"

# 2g. explicit helper file without an external digest
HELPER_DIR="${TMP_ROOT}/helper"
mkdir -p "${HELPER_DIR}"
tar -xzf "${ASSET}" -C "${HELPER_DIR}" "assets/zig/${HOST_TRIPLE}/bin/rill-xray-agent-install"
HELPER_FILE="${HELPER_DIR}/assets/zig/${HOST_TRIPLE}/bin/rill-xray-agent-install"
D="${TMP_ROOT}/dest-nopin2"; sentinel_dir "${D}"
neg_case "helper without pin" "必须同时提供外部可信的 RILL_XRAY_AGENT_HELPER_SHA256" \
    "${CO_OK}" "${D}" "RILL_XRAY_AGENT_HELPER_FILE=${HELPER_FILE}"

# 2h. explicit helper digest conflicting with the Canonical Pin
D="${TMP_ROOT}/dest-conflict"; sentinel_dir "${D}"
neg_case "conflicting helper pin" "与 Canonical Pin 冲突" "${CO_OK}" "${D}" \
    "RILL_XRAY_AGENT_HELPER_FILE=${HELPER_FILE}" \
    "RILL_XRAY_AGENT_HELPER_SHA256=$(printf '0%.0s' $(seq 64))"

# 2i. helper supplied as a symlink (the verified path must be executable)
ln -sf "${HELPER_FILE}" "${TMP_ROOT}/helper-link"
D="${TMP_ROOT}/dest-link"; sentinel_dir "${D}"
neg_case "symlinked helper" "拒绝符号链接" "${CO_OK}" "${D}" \
    "RILL_XRAY_AGENT_HELPER_FILE=${TMP_ROOT}/helper-link" \
    "RILL_XRAY_AGENT_HELPER_SHA256=${HOST_HELPER_SHA}"

# 2j. explicit pins are honoured (offline kit transferred without the pin file)
D="${TMP_ROOT}/dest-explicit"
if out=$((
        export _TEST_MODE=1 DESTDIR="${D}" \
            RILL_XRAY_AGENT_BUNDLE_SHA256="${BUNDLE_SHA}" \
            RILL_XRAY_AGENT_HELPER_FILE="${HELPER_FILE}" \
            RILL_XRAY_AGENT_HELPER_SHA256="${HOST_HELPER_SHA}"
        # shellcheck source=/dev/null
        source "${CO_NOPIN}/install.sh" >/dev/null 2>&1
        rxa_install_bootstrap
    ) 2>&1); then
    ok "explicit offline pins install without the checkout pin file"
else
    bad "explicit offline pins failed: ${out}"
fi
[[ -x "${D}/opt/rill-xray-agent/bin/rill-xray-agent" ]] \
    && ok "explicit offline pin install produced the native payload" \
    || bad "explicit offline pin install produced no payload"

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" == 0 ]]
