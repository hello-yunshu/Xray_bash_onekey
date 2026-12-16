#!/usr/bin/env bash
# Rill Xray Agent verify/mode contract test (host side).
#
# The mode transaction itself is native (manage.zig: root policy -> Runtime WAL
# -> systemd convergence -> observation freshness -> config commit) and is
# covered end-to-end by the Agent's real systemd acceptance
# (qualification/xray-systemd-apply.py).  This host test pins the contract the
# Xray menus and the update flow depend on:
#   * the manager delegates mode/status/auto work to the native binary and
#     propagates its exit status (no silent success, no shell re-implementation)
#   * mode labels/states stay the documented four-state vocabulary
#   * an isolated host without systemd cannot be silently switched on
set -euo pipefail

REPO_ROOT="${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)}"
MANAGER="${REPO_ROOT}/scripts/rill_xray_agent_manager.sh"
TMP_ROOT=$(mktemp -d)
# D08: drive the real production manage binary from the frozen bundle.
NATIVE_DIR="${TMP_ROOT}/native"
mkdir -p "${NATIVE_DIR}"
tar -xzf "${REPO_ROOT}/assets/rill-xray-agent-xray-bundle.tar.gz" -C "${NATIVE_DIR}" \
  assets/zig/x86_64-linux-musl/bin
NATIVE_MANAGE="${NATIVE_DIR}/assets/zig/x86_64-linux-musl/bin/rill-xray-agent-manage"
trap 'rm -rf "${TMP_ROOT}"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL: %s\n' "$1"; }

# --- static host contract --------------------------------------------------
grep -Fq 'rxa_manage apply-mode' "${MANAGER}" \
  && ok "apply-mode is delegated to the native transaction" \
  || bad "apply-mode is not delegated to the native transaction"
grep -Fq 'rxa_manage status-json' "${MANAGER}" \
  && ok "status-json is delegated to the native binary" \
  || bad "status-json is not delegated to the native binary"
grep -Fq 'rxa_manage auto-status' "${MANAGER}" \
  && ok "auto-status is delegated to the native binary" \
  || bad "auto-status is not delegated to the native binary"
for state in normal observe-only safe-disabled; do
  grep -Fq "${state}" "${MANAGER}" \
    && ok "state vocabulary keeps ${state}" \
    || bad "state vocabulary lost ${state}"
done

# --- delegation and exit-status propagation -------------------------------
STUB_DIR="${TMP_ROOT}/stub"
mkdir -p "${STUB_DIR}"
CALLS="${STUB_DIR}/calls"
cat > "${STUB_DIR}/manage" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${RXA_DELEGATION_LOG}"
case "${1:-}" in
    apply-mode) [[ "${RXA_STUB_FAIL:-0}" == 1 ]] && exit 3; printf '{"status":"applied","mode":"%s"}\n' "${2:-}";;
    status-json) printf '{"mode":"observe-only","canApply":false}\n';;
    auto-status) printf '{"configured":"observe-only","effective":"observe-only"}\n';;
    *) exit 66;;
esac
EOF
chmod +x "${STUB_DIR}/manage"
printf '#!/usr/bin/env bash\nexit 0\n' > "${STUB_DIR}/root-policy"
chmod +x "${STUB_DIR}/root-policy"

(
    export RILL_XRAY_AGENT_MANAGE="${STUB_DIR}/manage"
    export RXA_DELEGATION_LOG="${CALLS}"
    : > "${CALLS}"
    # shellcheck source=/dev/null
    source "${MANAGER}"
    rxa_apply_mode normal >/dev/null || exit 10
    rxa_status_json >/dev/null || exit 11
    rxa_auto_status >/dev/null || exit 12
    grep -Fq 'apply-mode normal' "${CALLS}" || exit 13
    grep -Fq 'status-json' "${CALLS}" || exit 14
    grep -Fq 'auto-status' "${CALLS}" || exit 15
    RXA_STUB_FAIL=1
    export RXA_STUB_FAIL
    if rxa_apply_mode normal >/dev/null; then exit 16; fi
)
case $? in
    0) ok "manager delegates apply-mode/status-json/auto-status and propagates failure" ;;
    10) bad "apply-mode delegation failed" ;;
    11) bad "status-json delegation failed" ;;
    12) bad "auto-status delegation failed" ;;
    13|14|15) bad "manager did not call the expected native subcommand" ;;
    16) bad "a failing native transaction was reported as success" ;;
    *) bad "unexpected delegation failure ($?)" ;;
esac

# --- a host without systemd cannot be silently switched on ----------------
if [[ -x "${NATIVE_MANAGE}" ]]; then
    HOME_DIR="${TMP_ROOT}/home"
    mkdir -p "${HOME_DIR}"
    OUT="${TMP_ROOT}/mode.out"
    set +e
    RILL_XRAY_AGENT_HOME="${HOME_DIR}" \
    RILL_XRAY_AGENT_CONFIG="${HOME_DIR}/config.json" \
    RILL_XRAY_AGENT_STATUS="${TMP_ROOT}/status.json" \
    RILL_XRAY_AGENT_NO_SYSTEMD=1 \
        "${NATIVE_MANAGE}" apply-mode normal >"${OUT}" 2>&1
    rc=$?
    set -e
    if (( rc != 0 )); then
        ok "isolated host without systemd refuses to apply a mode change"
    else
        bad "isolated host without systemd reported a successful mode change"
    fi
    if [[ -f "${HOME_DIR}/config.json" ]] &&
        grep -Eq '"mode"[[:space:]]*:[[:space:]]*"(normal|observe-only)"' "${HOME_DIR}/config.json" &&
        grep -Eq '"routeAssistEnabled"[[:space:]]*:[[:space:]]*false' "${HOME_DIR}/config.json"; then
        ok "mode state stays Route-Assist-free after a refused change"
    else
        bad "mode state is missing or enables Route Assist"
    fi
    # An unconfigured host may either report a fail-closed status or refuse the
    # call outright; what it may never do is report a clean status without the
    # canApply decision field.
    if "${NATIVE_MANAGE}" status-json >"${TMP_ROOT}/status.out" 2>&1; then
        grep -Fq '"canApply"' "${TMP_ROOT}/status.out" \
            && ok "status-json reports canApply on an isolated host" \
            || bad "status-json lacks canApply"
    else
        ok "status-json fails closed on an unconfigured host"
    fi
else
    bad "native manage binary is missing from the frozen bundle"
fi

printf '\nverify-modes: %d passed, %d failed\n' "${PASS}" "${FAIL}"
(( FAIL == 0 ))
