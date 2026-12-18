#!/usr/bin/env bash
# R2 regression: the release-version gate that decides between the trusted
# native helper chain and the documented legacy extraction path.
#
# The old implementation compared versions with Bash arithmetic.  `3.3.08`
# raised "value too great for base" (octal), the failing `(( ))` produced a
# non-zero status, and the surrounding if/else silently routed a native package
# into the legacy tar path.  This test exercises the REAL functions from
# install.sh (never a copy) and additionally proves that an invalid version
# fails closed BEFORE any download or unpack is attempted.
#
# Run: bash .github/test/test_rill_native_version_gate.sh

set -uo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
ASSET="${REPO_DIR}/assets/rill-xray-agent-xray-bundle.tar.gz"

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); printf '  PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL: %s\n' "$1"; }

TMP_ROOT=$(mktemp -d)
trap 'rm -rf "${TMP_ROOT}"' EXIT
MARK="${TMP_ROOT}/forbidden-calls"

export _TEST_MODE=1
# shellcheck source=/dev/null
source "${REPO_DIR}/install.sh" >/dev/null 2>&1
# install.sh pins PATH for production hosts; keep the harness deterministic.
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
export PATH

[[ "${RILL_NATIVE_HELPER_MIN_VERSION}" == "3.3.7" ]] \
    && ok "native helper floor is ${RILL_NATIVE_HELPER_MIN_VERSION}" \
    || bad "unexpected native helper floor: ${RILL_NATIVE_HELPER_MIN_VERSION}"

# --- 1. routing matrix -----------------------------------------------------
declare -a LEGACY_VERSIONS=(3.3.6)
declare -a NATIVE_VERSIONS=(3.3.7 3.3.8 3.3.10 3.4.0 4.0.0)
declare -a INVALID_VERSIONS=(
    3.3.08
    03.3.7
    3.3.07
    3.3
    3.3.7.1
    3.3.7-rc1
    " 3.3.7"
    "3.3.7 "
    ""
    v3.3.7
    3.3.-1
    1234567890.1234567890.1234567890
    99999999999999999999999999.0.0
)

for v in "${LEGACY_VERSIONS[@]}"; do
    out=$(rxa_release_channel "${v}" 2>"${TMP_ROOT}/err")
    rc=$?
    if [[ ${rc} -eq 0 && "${out}" == "legacy" ]] && [[ ! -s "${TMP_ROOT}/err" ]]; then
        ok "${v} routes to the legacy path"
    else
        bad "${v} should be legacy (rc=${rc}, out=${out}, err=$(cat "${TMP_ROOT}/err"))"
    fi
    rxa_release_requires_native_helper "${v}"
    [[ $? -eq 1 ]] && ok "${v} does not require the native helper" \
        || bad "${v} helper predicate should return 1"
done

for v in "${NATIVE_VERSIONS[@]}"; do
    out=$(rxa_release_channel "${v}" 2>"${TMP_ROOT}/err")
    rc=$?
    if [[ ${rc} -eq 0 && "${out}" == "native" ]] && [[ ! -s "${TMP_ROOT}/err" ]]; then
        ok "${v} routes to the native helper chain"
    else
        bad "${v} should be native (rc=${rc}, out=${out}, err=$(cat "${TMP_ROOT}/err"))"
    fi
done

for v in "${INVALID_VERSIONS[@]}"; do
    out=$(rxa_release_channel "${v}" 2>"${TMP_ROOT}/err")
    rc=$?
    [[ ${rc} -eq 2 && -z "${out}" ]] \
        && ok "invalid version '${v}' is rejected (rc=2)" \
        || bad "invalid version '${v}' not rejected (rc=${rc}, out=${out})"
    rxa_release_requires_native_helper "${v}"
    [[ $? -eq 2 ]] \
        && ok "invalid version '${v}' is never treated as an old release" \
        || bad "invalid version '${v}' produced a boolean helper decision"
done

# No arithmetic diagnostics may escape for any tested input.
if bash -c "
    export _TEST_MODE=1
    source '${REPO_DIR}/install.sh' >/dev/null 2>&1
    for v in ${INVALID_VERSIONS[*]@Q} 3.3.6 3.3.7; do
        rxa_release_channel \"\$v\" >/dev/null
    done" 2>"${TMP_ROOT}/arith"; then
    if [[ ! -s "${TMP_ROOT}/arith" ]]; then
        ok "no octal/overflow arithmetic diagnostics for any version input"
    else
        bad "arithmetic diagnostics leaked: $(cat "${TMP_ROOT}/arith")"
    fi
else
    bad "version matrix raised a shell error: $(cat "${TMP_ROOT}/arith")"
fi

# --- 2. entry-level: invalid versions must fail before download/unpack -----
[[ -f "${ASSET}" ]] || { echo "missing ${ASSET}"; exit 99; }
BUNDLE_SHA=$(sha256sum "${ASSET}" | awk '{print $1}')

STAGE="${TMP_ROOT}/stage"
mkdir -p "${STAGE}/etc/rill-xray-agent"
printf '%s\n' '{"mode":"safe-disabled"}' >"${STAGE}/etc/rill-xray-agent/config.json"
cp "${STAGE}/etc/rill-xray-agent/config.json" "${TMP_ROOT}/config.before"

for v in "${INVALID_VERSIONS[@]}"; do
    : >"${MARK}"
    # Shadow the download and unpack tools: neither may be reached for an
    # invalid version, and if they are this harness records it.
    (
        curl() { echo "curl $*" >>"${MARK}"; return 1; }
        tar()  { echo "tar $*" >>"${MARK}"; return 1; }
        export -f curl tar 2>/dev/null || true
        DESTDIR="${STAGE}" rxa_release_bundle_install "${v}" --upgrade "${ASSET}" "${BUNDLE_SHA}"
    ) >"${TMP_ROOT}/out" 2>"${TMP_ROOT}/err"
    rc=$?
    if [[ ${rc} -ne 0 ]]; then
        ok "release install refuses invalid version '${v}' (rc=${rc})"
    else
        bad "release install accepted invalid version '${v}'"
    fi
    if [[ ! -s "${MARK}" ]]; then
        ok "no download/unpack attempt for invalid version '${v}'"
    else
        bad "invalid version '${v}' still reached: $(cat "${MARK}")"
    fi
    grep -q '版本号格式' "${TMP_ROOT}/err" \
        && ok "invalid version '${v}' reports an explicit version error" \
        || bad "invalid version '${v}' has no explicit error: $(cat "${TMP_ROOT}/err")"
    cmp -s "${STAGE}/etc/rill-xray-agent/config.json" "${TMP_ROOT}/config.before" \
        && ok "existing configuration untouched for '${v}'" \
        || bad "existing configuration changed for '${v}'"
done

# --- 3. entry-level: reconciliation also fails before downloading ----------
: >"${MARK}"
(
    curl() { echo "curl $*" >>"${MARK}"; return 1; }
    tar()  { echo "tar $*" >>"${MARK}"; return 1; }
    DESTDIR="${TMP_ROOT}/reconcile" rxa_reconcile_release "3.3.08"
) >"${TMP_ROOT}/rec.out" 2>"${TMP_ROOT}/rec.err"
rec_rc=$?
[[ ${rec_rc} -ne 0 ]] && ok "reconciliation refuses an invalid shell version" \
    || bad "reconciliation accepted 3.3.08"
[[ ! -s "${MARK}" ]] && ok "reconciliation performs no download for an invalid version" \
    || bad "reconciliation reached: $(cat "${MARK}")"

# --- 4. the documented legacy version still works end to end --------------
LEGACY_BUNDLE="${TMP_ROOT}/legacy-bundle.tar.gz"
mkdir -p "${TMP_ROOT}/legacy-tree/scripts" "${TMP_ROOT}/legacy-tree/systemd"
cat >"${TMP_ROOT}/legacy-tree/scripts/rill_xray_agent_install.sh" <<'SH'
#!/usr/bin/env bash
echo "legacy-installer-ran"
exit 0
SH
tar -czf "${LEGACY_BUNDLE}" -C "${TMP_ROOT}/legacy-tree" scripts systemd
LEGACY_SHA=$(sha256sum "${LEGACY_BUNDLE}" | awk '{print $1}')
if legacy_out=$(DESTDIR="${TMP_ROOT}/legacy-stage" rxa_release_bundle_install "3.3.6" --upgrade "${LEGACY_BUNDLE}" "${LEGACY_SHA}" 2>&1); then
    grep -q 'legacy-installer-ran' <<<"${legacy_out}" \
        && ok "3.3.6 keeps the documented legacy extraction path" \
        || bad "3.3.6 did not run the legacy installer"
else
    bad "3.3.6 legacy path failed: ${legacy_out}"
fi

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" == 0 ]]
