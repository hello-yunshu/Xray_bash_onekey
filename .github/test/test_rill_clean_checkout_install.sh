#!/usr/bin/env bash
# R1 acceptance: the DOCUMENTED entry installs the native payload from a clean
# checkout, as root, inside a real systemd PID1 container, with the network
# disabled -- and no environment variables pre-set.
#
# Executed inside the container by the "Clean checkout native install" job:
#   docker exec <ctr> bash /repo/.github/test/test_rill_clean_checkout_install.sh
#
# Covers the required matrix rows:
#   * clean checkout, no preset environment  -> real install, helper recorded
#   * complete offline material, no network  -> real install, native observer
#   * reinstall                              -> config and service preserved
#   * tampered material                      -> refused, old service unchanged

set -uo pipefail

REPO=${REPO:-/repo}
PIN="${REPO}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); printf '[PASS] %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '[FAIL] %s\n' "$1"; }
check() {
    local label=$1
    shift
    if "$@" >/tmp/rill-check.out 2>&1; then
        ok "${label}"
    else
        bad "${label}"
        tail -3 /tmp/rill-check.out | sed 's/^/       /'
    fi
}

[[ -f "${PIN}" ]] || { echo "missing ${PIN}" >&2; exit 99; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 99; }

case "$(uname -m)" in
    x86_64|amd64) TRIPLE=x86_64-linux-musl ;;
    aarch64|arm64) TRIPLE=aarch64-linux-musl ;;
    armv7l|armv7|armhf) TRIPLE=arm-linux-musleabihf ;;
    *) echo "unsupported qualification architecture: $(uname -m)" >&2; exit 99 ;;
esac
ASSET="rill-xray-agent-install-${TRIPLE}"
HELPER_SHA=$(jq -er --arg t "${TRIPLE}" '.nativeHelpers[$t].sha256' "${PIN}")
BUNDLE_SHA=$(jq -er '.bundleSha256' "${PIN}")

# --- 0. no interpreter, no toolchain --------------------------------------
for x in python python2 python3 zig; do
    if command -v "$x" >/dev/null 2>&1; then bad "${x} must be absent"; else ok "${x} absent"; fi
done
check "PID1 is systemd" test "$(ps -p 1 -o comm=)" = systemd

# The checkout is the only material used: bundle, pin and helper all come from
# it, and the run is executed with the network namespace unshared.
install_offline() { # checkout-dir
    unshare -n bash -c "
        cd '$1' || exit 1
        export _TEST_MODE=1
        # shellcheck source=/dev/null
        source ./install.sh >/dev/null 2>&1 || exit 1
        rxa_install_bootstrap
    "
}

# --- 1. clean checkout, no preset environment, no network ------------------
INSTALL_LOG=/tmp/rill-clean-install.log
if install_offline "${REPO}" 2>&1 | tee "${INSTALL_LOG}"; then
    ok "clean checkout install (network disabled) exit 0"
else
    bad "clean checkout install failed"
    tail -20 "${INSTALL_LOG}"
fi
grep -q "使用已校验的 native helper：${ASSET}" "${INSTALL_LOG}" \
    && ok "install recorded the pinned helper ${ASSET}" \
    || bad "install did not record the pinned helper"
grep -q "${HELPER_SHA}" "${INSTALL_LOG}" \
    && ok "recorded helper digest equals the Canonical Pin digest" \
    || bad "recorded helper digest is not the pinned digest"
grep -q "${BUNDLE_SHA}" "${INSTALL_LOG}" \
    && ok "helper verified the pinned bundle digest" \
    || bad "pinned bundle digest not observed in the helper output"

check "runtime unit active" systemctl is-active --quiet rill-xray-agent-runtime
check "agent unit active" systemctl is-active --quiet rill-xray-agent-agent
check "installed runtime is a native ELF" bash -c \
    'head -c4 /opt/rill-xray-agent/bin/rill-xray-agent-runtime | od -An -tx1 | grep -q "7f 45 4c 46"'
check "no Python payload tree" test ! -e /opt/rill-xray-agent/python
check "no Python files installed" bash -c \
    '! find /opt/rill-xray-agent -name "*.py" -o -name "python3" | grep -q .'
check "CLI health ready" bash -c \
    '/opt/rill-xray-agent/bin/rill-xray-agent --json health | grep -q "\"status\": \"ready\""'
check "native observer" /opt/rill-xray-agent/bin/rill-xray-agent-observer
check "native manage status" bash -c \
    '/opt/rill-xray-agent/bin/rill-xray-agent-manage status-json | grep -q "\"installed\":true"'
check "native root policy" /opt/rill-xray-agent/bin/rill-xray-agent-root-policy status
check "config installed" test -f /etc/rill-xray-agent/config.json

# --- 2. reinstall keeps the configuration and the service ------------------
CONFIG_SHA=$(sha256sum /etc/rill-xray-agent/config.json | awk '{print $1}')
if install_offline "${REPO}" >/tmp/rill-reinstall.log 2>&1; then
    ok "reinstall exit 0"
else
    bad "reinstall failed"
    tail -20 /tmp/rill-reinstall.log
fi
[[ "$(sha256sum /etc/rill-xray-agent/config.json | awk '{print $1}')" == "${CONFIG_SHA}" ]] \
    && ok "reinstall preserved the existing configuration" \
    || bad "reinstall rewrote the existing configuration"
check "runtime active after reinstall" systemctl is-active --quiet rill-xray-agent-runtime
check "health after reinstall" bash -c \
    '/opt/rill-xray-agent/bin/rill-xray-agent --json health | grep -q "\"status\": \"ready\""'

# --- 3. tampered material is refused and changes nothing -------------------
RUNTIME_SHA=$(sha256sum /opt/rill-xray-agent/bin/rill-xray-agent-runtime | awk '{print $1}')
rm -rf /tmp/rill-bad && cp -a "${REPO}" /tmp/rill-bad
printf 'x' >>/tmp/rill-bad/assets/rill-xray-agent-xray-bundle.tar.gz
if install_offline /tmp/rill-bad >/tmp/rill-bad.log 2>&1; then
    bad "tampered bundle was accepted"
else
    ok "tampered bundle refused"
fi
grep -q 'bundle 与可信摘要不一致' /tmp/rill-bad.log \
    && ok "tampered bundle refusal names the digest mismatch" \
    || bad "tampered bundle refusal has no explicit diagnostic: $(tail -2 /tmp/rill-bad.log)"
[[ "$(sha256sum /opt/rill-xray-agent/bin/rill-xray-agent-runtime | awk '{print $1}')" == "${RUNTIME_SHA}" ]] \
    && ok "failed install left the installed runtime untouched" \
    || bad "failed install replaced the installed runtime"
[[ "$(sha256sum /etc/rill-xray-agent/config.json | awk '{print $1}')" == "${CONFIG_SHA}" ]] \
    && ok "failed install left the configuration untouched" \
    || bad "failed install changed the configuration"
check "runtime still active after the failed install" systemctl is-active --quiet rill-xray-agent-runtime

# --- 4. a pin without this architecture is refused up front ---------------
rm -rf /tmp/rill-noarch && cp -a "${REPO}" /tmp/rill-noarch
jq --arg t "${TRIPLE}" 'del(.nativeHelpers[$t])' \
    "/tmp/rill-noarch/repository_files/rill_integration/RILL_CANONICAL_PIN.json" >/tmp/pin.json
mv /tmp/pin.json "/tmp/rill-noarch/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
if install_offline /tmp/rill-noarch >/tmp/rill-noarch.log 2>&1; then
    bad "pin without this architecture was accepted"
else
    ok "pin without this architecture refused"
fi
grep -q 'Canonical Pin 缺少当前架构' /tmp/rill-noarch.log \
    && ok "missing-architecture refusal tells how to supply the helper" \
    || bad "missing-architecture refusal has no explicit diagnostic"
check "runtime still active after the missing-architecture attempt" \
    systemctl is-active --quiet rill-xray-agent-runtime

printf '\nCLEAN CHECKOUT INSTALL TOTALS: %d PASS, %d FAIL\n' "${PASS}" "${FAIL}"
[[ ${FAIL} -eq 0 ]]
