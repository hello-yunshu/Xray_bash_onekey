#!/usr/bin/env bash
set -o pipefail

RILL_XRAY_AGENT_HOME=${RILL_XRAY_AGENT_HOME:-/etc/rill-xray-agent}
RILL_XRAY_AGENT_CONFIG=${RILL_XRAY_AGENT_CONFIG:-${RILL_XRAY_AGENT_HOME}/config.json}
RILL_XRAY_AGENT_STATUS=${RILL_XRAY_AGENT_STATUS:-/var/lib/rill-xray-agent-xray/status/xray-observation.json}
RILL_XRAY_AGENT_CLI=${RILL_XRAY_AGENT_CLI:-/opt/rill-xray-agent/bin/rill-xray-agent}
# Native manager/verify business rules. Tests and isolated install fixtures
# override this path with the same environment ABI as the other helpers.
RILL_XRAY_AGENT_MANAGE=${RILL_XRAY_AGENT_MANAGE:-/opt/rill-xray-agent/bin/rill-xray-agent-manage}
RILL_XRAY_AGENT_OBSERVER=${RILL_XRAY_AGENT_OBSERVER:-/opt/rill-xray-agent/bin/rill-xray-agent-observer}
# P0-8: root-authoritative execution-policy helper. The Xray manager (running
# as root) invokes this for EVERY authority-relevant transition: mode change,
# routeStage change, auto confirm/revoke, safe-disable, fuse acknowledge and
# policy reset. The helper bumps executionEpoch on each transition so queued
# ApplyRequests become stale; the Runtime re-reads the safe projection.
RILL_XRAY_AGENT_ROOT_POLICY_HELPER=${RILL_XRAY_AGENT_ROOT_POLICY_HELPER:-/opt/rill-xray-agent/bin/rill-xray-agent-root-policy}
RILL_XRAY_AGENT_HEADER_STATE='AI 判断: 未安装'
RILL_XRAY_AGENT_HEADER_MODE='工作模式: 不可用'
RILL_XRAY_AGENT_HEADER_RUNTIME='服务: 未运行'
RILL_XRAY_AGENT_HEADER_ROUTE='路由辅助: 关闭'
RILL_XRAY_AGENT_HEADER_AUTO='自动修改: 暂未开放'
export RILL_XRAY_AGENT_HEADER_STATE RILL_XRAY_AGENT_HEADER_MODE
export RILL_XRAY_AGENT_HEADER_RUNTIME RILL_XRAY_AGENT_HEADER_ROUTE
export RILL_XRAY_AGENT_HEADER_AUTO
# RillML prebuilt native runtime: ROOT-owned lifecycle tree (staging/current/
# rollback). The manager (root) operates it via the CLI root-only `rillml`
# subcommand; the Runtime only reflects the verified installed tree through
# the read-only rillmlStatus IPC surface (never downloads / mutates).
RILL_XRAY_AGENT_RILLML_ROOT=${RILL_XRAY_AGENT_RILLML_ROOT:-/var/lib/rill-xray-agent-rillml}
RILL_XRAY_AGENT_HEADER_RILLML='RillML: 未安装'
export RILL_XRAY_AGENT_RILLML_ROOT RILL_XRAY_AGENT_HEADER_RILLML

rxa_systemctl() {
    [[ ${RILL_XRAY_AGENT_NO_SYSTEMD:-0} == 1 ]] && return 0
    if command -v timeout >/dev/null 2>&1; then
        timeout --foreground --kill-after=2s 15s systemctl "$@"
    else
        systemctl "$@"
    fi
}

rxa_manage() {
    local manage=$RILL_XRAY_AGENT_MANAGE
    if [[ ! -x "$manage" && "$manage" == /opt/rill-xray-agent/bin/rill-xray-agent-manage ]]; then
        # Checkout/test convenience only: never used by an installed tree and
        # never a Python fallback. Explicit overrides always win.
        local checkout=${RILL_XRAY_AGENT_MANAGE_CHECKOUT:-}
        if [[ -z "$checkout" && -n "${BASH_SOURCE[0]:-}" ]]; then
            checkout=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." 2>/dev/null && pwd)
        fi
        if [[ -n "$checkout" && -x "$checkout/zig/zig-out/bin/rill-xray-agent-manage" ]]; then
            manage=$checkout/zig/zig-out/bin/rill-xray-agent-manage
        fi
    fi
    [[ -x "$manage" ]] || return 127
    "$manage" "$@"
}

rxa_config_init() {
    rxa_manage config-init
}

rxa_get() {
    rxa_manage config-get "$1"
}

rxa_set() {
    rxa_manage config-set "$1" "$2"
}

rxa_runtime() {
    # Compatibility shell adapter for older host hooks. Strip the legacy
    # --json/--socket flags and forward the business request to native IPC.
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json) shift ;;
            --socket) shift 2 ;;
            *) break ;;
        esac
    done
    local cmd=${1:-}
    case "$cmd" in
        config|diagnose|timeline) rxa_manage runtime-forward "$cmd" ;;
        mode) rxa_manage apply-mode "${2:-}" ;;
        route-stage) rxa_manage route-stage "${2:-}" ;;
        rillml-status|rillmlStatus) rxa_manage runtime-forward rillmlStatus ;;
        auto-status) rxa_manage auto-status ;;
        *) return 64 ;;
    esac
}

# ---- RillML native runtime lifecycle (root-only, §P0-16) ----------------
# The manager is the ROOT operator entrypoint for the RillML prebuilt runtime.
# Lifecycle operations (install/upgrade/reinstall/rollback) directly operate
# the ROOT-owned tree via the CLI's root-only `rillml` subcommand and NEVER go
# through the Runtime IPC (the unprivileged Runtime is read-only for RillML).
# The read-only status surface (rillmlStatus) IS available over IPC and is what
# the header / status display uses.

rxa_rillml() {
    # Root-only RillML lifecycle via the single authoritative CLI. The CLI
    # fails closed with rootRequired when not running as euid 0.
    "$RILL_XRAY_AGENT_CLI" --json --rillml-root "$RILL_XRAY_AGENT_RILLML_ROOT" rillml "$@"
}

rxa_rillml_native_status() {
    # Read-only native-runtime status over the Runtime IPC (unprivileged).
    # Emits the nativeRuntime surface JSON on stdout; fails closed (1) when
    # the Runtime is down or the IPC does not answer.
    rxa_manage runtime-forward rillmlStatus
}

rxa_rillml_state_label() {
    case "${1:-}" in
        active) gettext "已启用" ;;
        unavailable) gettext "未安装" ;;
        *) gettext "不可用" ;;
    esac
}

rxa_rillml_status_display() {
    # Root view: detailed lifecycle status straight from the authoritative
    # tree (current / rollback / platform). Read-only; requires root.
    local out
    out=$(rxa_rillml status 2>/dev/null) || {
        printf '%s\n' "$(gettext "RillML 状态读取失败（需要 root 权限）")"
        return 1
    }
    local fields
    if ! fields=$(rxa_manage rillml-fields "${out}"); then
        printf '%s\n' "$(gettext "RillML 状态读取失败")"
        return 0
    fi
    # The native projection is one JSON object; display labels remain shell.
    local supported available reason os arch libc current rollback
    read -r supported available reason os arch libc current rollback <<<"$(rxa_manage rillml-text "${out}" 2>/dev/null)" || true
    if [[ "${supported:-false}" == true ]]; then
        printf 'RillML: %s\n' "$(if [[ "${available:-false}" == true ]]; then gettext "已启用"; else gettext "未安装"; fi)"
        printf '  %s: %s/%s/%s\n' "$(gettext "目标平台")" "${os:-?}" "${arch:-?}" "${libc:-?}"
        printf '  %s: %s\n' "$(gettext "已激活版本")" "${current:--}"
        printf '  %s: %s\n' "$(gettext "回滚可用")" "${rollback:--}"
    else
        printf 'RillML: %s (%s)\n' "$(gettext "不支持")" "${reason:-?}"
    fi
}

rxa_rillml_install() {
    local answer out
    printf '%s\n' "$(gettext "将下载并安装 RillML 预编译运行时（需联网获取 signed stable index）。")"
    printf '%s' "$(gettext "确认安装吗？ [y/N]: ")"
    IFS= read -r answer || answer=""
    case ${answer} in
        y|Y|yes|YES|Yes|是) ;;
        *) printf '%s\n' "$(gettext "已取消。")"; return 0 ;;
    esac
    out=$(rxa_rillml install --probe lightweight 2>&1) || { printf '%s\n' "${out}"; printf '%s\n' "$(gettext "RillML 安装失败。")"; return 1; }
    printf '%s\n' "${out}"
}

rxa_rillml_upgrade() {
    local answer out
    printf '%s\n' "$(gettext "将检查并升级到可用的 RillML 预编译运行时（严格拒绝降级）。")"
    printf '%s' "$(gettext "确认升级吗？ [y/N]: ")"
    IFS= read -r answer || answer=""
    case ${answer} in
        y|Y|yes|YES|Yes|是) ;;
        *) printf '%s\n' "$(gettext "已取消。")"; return 0 ;;
    esac
    out=$(rxa_rillml upgrade --probe lightweight 2>&1) || { printf '%s\n' "${out}"; printf '%s\n' "$(gettext "RillML 升级失败。")"; return 1; }
    printf '%s\n' "${out}"
}

rxa_rillml_reinstall() {
    local answer out
    printf '%s\n' "$(gettext "将重新安装当前版本的 RillML 预编译运行时。")"
    printf '%s' "$(gettext "确认重新安装吗？ [y/N]: ")"
    IFS= read -r answer || answer=""
    case ${answer} in
        y|Y|yes|YES|Yes|是) ;;
        *) printf '%s\n' "$(gettext "已取消。")"; return 0 ;;
    esac
    out=$(rxa_rillml reinstall --probe lightweight 2>&1) || { printf '%s\n' "${out}"; printf '%s\n' "$(gettext "RillML 重新安装失败。")"; return 1; }
    printf '%s\n' "${out}"
}

rxa_rillml_rollback() {
    local answer out
    printf '%s\n' "$(gettext "将回滚到上一个已验证的 RillML 版本（无可用时失败）。")"
    printf '%s' "$(gettext "确认回滚吗？ [y/N]: ")"
    IFS= read -r answer || answer=""
    case ${answer} in
        y|Y|yes|YES|Yes|是) ;;
        *) printf '%s\n' "$(gettext "已取消。")"; return 0 ;;
    esac
    out=$(rxa_rillml rollback 2>&1) || { printf '%s\n' "${out}"; printf '%s\n' "$(gettext "RillML 回滚失败。")"; return 1; }
    printf '%s\n' "${out}"
}

# ---- P0-8: root execution-policy orchestration -------------------------
# The Xray manager is the ROOT operator entrypoint. Every authority-relevant
# transition (mode change, routeStage change, auto confirm/revoke, safe-disable,
# fuse acknowledge, policy reset) MUST go through the one-shot root execution
# policy helper so executionEpoch is bumped (queued ApplyRequests become stale)
# and the unprivileged Runtime projection is refreshed. The helper is root-only
# and fail-closed on corruption; a missing/unavailable helper fails the
# transition instead of allowing a half-state.

rxa_root_policy() {
    # Invoke the one-shot root execution-policy helper.
    # RILL_XRAY_AGENT_ROOT_POLICY_HELPER overrides the path (tests / sandbox).
    local helper=${RILL_XRAY_AGENT_ROOT_POLICY_HELPER:-/opt/rill-xray-agent/bin/rill-xray-agent-root-policy}
    [[ -x "$helper" ]] || return 1
    "$helper" "$@"
}

rxa_root_policy_ok() {
    # Read-only current policy projection; native parser fails closed and the
    # config fallback remains a preference, never an execution authority.
    rxa_manage root-policy-field mode
}

rxa_root_policy_route_stage() {
    rxa_manage root-policy-field routeStage
}

rxa_root_policy_sync_mode() {
    rxa_manage root-policy-sync-mode "${1:-}"
}

rxa_apply_route_stage() {
    rxa_manage route-stage "${1:-}"
}

rxa_apply_auto_confirm() {
    rxa_manage auto-confirm
}

rxa_apply_auto_revoke() {
    rxa_manage auto-revoke
}

rxa_acknowledge_fuse() {
    rxa_manage fuse-ack
}

# P1-2: integration capability floor. Compatibility is decided by a SCHEMA
# FLOOR (>=, never a strict equality) PLUS a REQUIRED-CAPABILITY floor. A
# candidate is compatible only when its numeric schema is at or above the
# floor AND every required capability is really present as a live off-line
# dispatch branch.
RILL_XRAY_AGENT_INTEGRATION_SCHEMA_FLOOR=${RILL_XRAY_AGENT_INTEGRATION_SCHEMA_FLOOR:-2}
RILL_XRAY_AGENT_REQUIRED_CAPABILITIES=${RILL_XRAY_AGENT_REQUIRED_CAPABILITIES:-"status verify mode safe-disable uninstall-v2 diagnose timeline"}

# P1-2: returns 0 only when the candidate REALLY provides ${cap} as a live
# off-line dispatch branch (a real case line routing to a real rxa_dispatch
# action). A comment line, a bare string, or a missing dispatch fails closed.
rxa_capability_present() {
    rxa_manage capability-present "${1:-}" "${2:-}"
}

rxa_candidate_guard() {
    # Validates a freshly downloaded install.sh candidate before it is ever
    # allowed to replace the running script. Returns 0 only when every
    # integration anchor and the shell syntax check succeed.
    # P1-2: schema floor (>=, never strict equality) + capability floor.
    # A candidate is compatible when its numeric schema is at or above the
    # floor AND every required capability is really dispatched. A higher
    # schema that still provides all capabilities keeps passing.
    local candidate=${1:-} block rtmp rc
    [[ -f "${candidate}" ]] || return 1
    RILL_XRAY_AGENT_INTEGRATION_SCHEMA_FLOOR="${RILL_XRAY_AGENT_INTEGRATION_SCHEMA_FLOOR}" \
    RILL_XRAY_AGENT_REQUIRED_CAPABILITIES="${RILL_XRAY_AGENT_REQUIRED_CAPABILITIES}" \
        rxa_manage guard-static "${candidate}" || return 1
    block=$(sed -n '/^# [B]EGIN RILL XRAY AGENT INTEGRATION$/,/^# [E]ND RILL XRAY AGENT INTEGRATION$/p' "${candidate}")
    [[ -n "${block}" ]] || return 1
    rtmp=$(mktemp -d) || return 1
    if RILL_XRAY_AGENT_PROBE_BLOCK="${block}" RILL_XRAY_AGENT_PROBE_ROOT="${rtmp}" \
        RILL_XRAY_AGENT_MANAGE="${RILL_XRAY_AGENT_MANAGE}" \
        bash -c '
set -u
rt=${RILL_XRAY_AGENT_PROBE_ROOT}
mkdir -p "${rt}/bin" "${rt}/cfgs" "${rt}/xraybin" "${rt}/nginxbin" "${rt}/logs" "${rt}/state" "${rt}/etc-rill/scripts"
# Fake host tooling: the probe must never touch the real system.
cat > "${rt}/bin/systemctl" <<EOF
#!/usr/bin/env bash
exit 0
EOF
cat > "${rt}/bin/xray" <<EOF
#!/usr/bin/env bash
[ "\${1}" = "run" ] && [ "\${2}" = "-test" ] && exit 0
exit 0
EOF
cat > "${rt}/bin/nginx" <<EOF
#!/usr/bin/env bash
[ "\${1}" = "-t" ] && exit 0
exit 0
EOF
cat > "${rt}/bin/ss" <<JEOF
#!/usr/bin/env bash
printf "LISTEN 0 4096 0.0.0.0:60000 0.0.0.0:* inet sshd\n"
printf "LISTEN 0 4096 0.0.0.0:61000 0.0.0.0:* inet sshd\n"
printf "LISTEN 0 4096 0.0.0.0:61001 0.0.0.0:* inet sshd\n"
printf "LISTEN 0 4096 0.0.0.0:61002 0.0.0.0:* inet sshd\n"
JEOF
cat > "${rt}/bin/jq" <<JQEOF
#!/usr/bin/env bash
exec "${RILL_XRAY_AGENT_MANAGE}" jq "\$@"
JQEOF
chmod +x "${rt}"/bin/*
export PATH="${rt}/bin:${PATH}"
printf "%s\n" "{\"tls\":\"TLS\",\"port\":60000,\"reality_add_nginx\":\"off\",\"ws_port\":61000,\"grpc_port\":61001,\"xhttp_port\":61002}" > "${rt}/cfgs/install_config.json"
printf "%s\n" "not json" > "${rt}/cfgs/broken.json"
cp "${rt}/bin/xray" "${rt}/xraybin/xray"
cp "${rt}/bin/nginx" "${rt}/nginxbin/nginx"
printf "%s\n" "{}" > "${rt}/cfgs/xray.json"
printf "%s\n" "{}" > "${rt}/cfgs/nginx.conf"
export RILL_XRAY_AGENT_INSTALL_CONFIG="${rt}/cfgs/install_config.json"
export RILL_XRAY_AGENT_XRAY_BIN="${rt}/xraybin/xray"
export RILL_XRAY_AGENT_XRAY_CONF="${rt}/cfgs/xray.json"
export RILL_XRAY_AGENT_NGINX_BIN="${rt}/nginxbin/nginx"
export RILL_XRAY_AGENT_NGINX_CONF="${rt}/cfgs/nginx.conf"
export RILL_XRAY_AGENT_LOG_DIR="${rt}/logs"
export RILL_XRAY_AGENT_CONFIG="${rt}/cfgs/config.json"
export RILL_XRAY_AGENT_HOME="${rt}/etc-rill"
export RILL_XRAY_AGENT_STATE="${rt}/state"
export RILL_XRAY_AGENT_MANAGER="${rt}/etc-rill/scripts/rill_xray_agent_manager.sh"
export RILL_XRAY_AGENT_STATUS="${rt}/status/xray-observation.json"
export _TEST_MODE=1
menu_pause(){ return 0; }
eval "${RILL_XRAY_AGENT_PROBE_BLOCK}" || exit 1
# 1) real function definitions, not comment strings.
for f in rxa_candidate_guard rxa_uninstall_prepare rxa_uninstall_commit \
         rxa_uninstall_abort rxa_uninstall_finish rxa_reconfigure_enter \
         rxa_reconfigure_leave rxa_host_healthy rxa_dispatch rxa_menu; do
    declare -F "$f" >/dev/null 2>&1 || exit 2
done
# 2) healthy host must be real, not the old any-active shortcut.
rxa_host_healthy || exit 3
# 3) unparseable config must be refused.
RILL_XRAY_AGENT_INSTALL_CONFIG="${rt}/cfgs/broken.json" rxa_host_healthy && exit 4
# 4) missing xray binary must be refused.
RILL_XRAY_AGENT_XRAY_BIN="${rt}/nonexistent" rxa_host_healthy && exit 4
# 5) offline-safe dispatch must really run and emit the observe JSON.
out=$(rxa_dispatch status) || exit 5
case "$out" in *installed*) ;; *) exit 6 ;; esac
# 6) reconfigure hooks are non-fatal with no agent state.
rxa_reconfigure_enter || exit 7
rxa_reconfigure_leave 0 || exit 7
# 7) uninstall contract: prepare no-op without Rill; commit fails safe when
#    the purge script is absent; abort keeps the host rc and finish routes 1.
rxa_uninstall_prepare || exit 8
rxa_uninstall_commit && exit 9
rxa_uninstall_finish 1
[ $? -eq 1 ] || exit 10
# 8) menu case 9 target must be a real function.
rxa_menu >/dev/null 2>&1 || exit 11
exit 0
'; then
        rc=0
    else
        rc=$?
    fi
    rm -rf "${rtmp}"
    return "${rc}"
}

rxa_verify_runtime_mode() {
    rxa_manage runtime-mode "${1:-}"
}

rxa_observe_valid() {
    rxa_manage observe-valid
}

rxa_observe_fresh() {
    rxa_manage observe-fresh
}

rxa_mode_state_matches_target() {
    rxa_manage mode-matches "${1:-}"
}

rxa_apply_mode() {
    # Full four-party transaction is implemented natively: root policy first,
    # Runtime WAL verification, systemd convergence, observation freshness,
    # then config commit; any failure restores Runtime/units/config/policy.
    # Compatibility contract markers for host audit tooling:
    #   rollback: rxa_runtime mode "$old"
    #   commit:   rxa_set mode "$mode"
    # Those steps execute inside manage.zig, not as duplicate shell rules.
    rxa_manage apply-mode "${1:-}"
}

rxa_status_json() {
    rxa_manage status-json
}

rxa_mode_label() {
    case "${1:-}" in
        normal) gettext "智能判断" ;;
        observe-only) gettext "仅观察" ;;
        safe-disabled) gettext "安全停用" ;;
        *) printf '%s' "${1:-}" ;;
    esac
}

rxa_auto_status() {
    # configured / rootAuthoritative / shadow / effective are computed from
    # real helper, Runtime and release-manifest responses inside native code.
    rxa_manage auto-status
}

rxa_ai_judgment_label() {
    case "${1:-}" in
        normal) gettext "已开启" ;;
        observe-only) gettext "仅观察" ;;
        safe-disabled) gettext "已停用" ;;
        *) gettext "不可用" ;;
    esac
}

rxa_install_testing_confirm() {
    local answer
    printf '\n%s\n' "$(gettext "提示：Rill AI 判断引擎目前仍处于测试阶段。")"
    printf '%s\n' "$(gettext "可能存在兼容性、判断准确性或稳定性问题，不能保证完全无故障。")"
    printf '%s\n' "$(gettext "安装后默认仅启用 AI 观察模式，路由辅助保持关闭。")"
    if [[ ${RILL_XRAY_AGENT_ACCEPT_TEST_RISK:-0} == 1 ]]; then
        return 0
    fi
    printf '%s' "$(gettext "确认了解测试风险并继续安装吗？ [y/N]: ")"
    IFS= read -r answer || answer=""
    case ${answer} in
        y|Y|yes|YES|Yes|是) return 0 ;;
        *)
            printf '%s\n' "$(gettext "已取消安装。")"
            return 1
            ;;
    esac
}

# Rill's own scripts are installed next to this manager
# (/etc/rill-xray-agent/scripts). Xray also ships a copy inside its scripts
# directory, but that copy can lag behind the installed payload, so the manager
# always prefers the scripts that live beside it and only falls back to Xray's
# directory when the paired script is missing. Without this the installed
# "install / uninstall" menu items ran ${scripts_dir} (Xray's directory) and
# failed with "No such file or directory" on a host where Xray's payload copy
# was absent or stale.
rxa_scripts_file() {
    local name=$1 here
    here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    if [[ -f "${here}/${name}" ]]; then
        printf '%s\n' "${here}/${name}"
        return 0
    fi
    printf '%s\n' "${scripts_dir:-${here}}/${name}"
}

rxa_install_with_notice() {
    rxa_install_testing_confirm || return 1
    # Prefer the host installer's bootstrap: it owns the Canonical-Pin trust
    # chain (or the immutable Release channel) and is the only route that can
    # install from a bundle tree. The installed copy below lives in
    # /etc/rill-xray-agent/scripts with no payload next to it, so running it in
    # place fails with "cp: cannot stat .../rill_payload".
    if declare -F rxa_install_bootstrap >/dev/null 2>&1; then
        rxa_install_bootstrap
        return $?
    fi
    bash "$(rxa_scripts_file rill_xray_agent_install.sh)"
}

rxa_refresh_summary() {
    local status mode
    if ! status=$(rxa_status_json 2>/dev/null); then
        RILL_XRAY_AGENT_HEADER_STATE="$(gettext "AI 判断: 未安装")"
        RILL_XRAY_AGENT_HEADER_MODE="$(gettext "工作模式: 不可用")"
        RILL_XRAY_AGENT_HEADER_RUNTIME="$(gettext "服务: 未运行")"
        RILL_XRAY_AGENT_HEADER_ROUTE="$(gettext "路由辅助: 关闭")"
        RILL_XRAY_AGENT_HEADER_RILLML="$(gettext "RillML: 不可用")"
        return 0
    fi
    mode=$(rxa_manage json-field mode "$status" 2>/dev/null) || mode=""
    RILL_XRAY_AGENT_HEADER_MODE="$(gettext "工作模式"): $(rxa_mode_label "$mode")"
    if rxa_systemctl is-active --quiet rill-xray-agent-runtime.service; then
        RILL_XRAY_AGENT_HEADER_STATE="$(gettext "AI 判断"): $(rxa_ai_judgment_label "$mode")"
        RILL_XRAY_AGENT_HEADER_RUNTIME="$(gettext "服务: 运行中")"
    else
        RILL_XRAY_AGENT_HEADER_STATE="$(gettext "AI 判断: 不可用")"
        RILL_XRAY_AGENT_HEADER_RUNTIME="$(gettext "服务: 未运行")"
    fi
    RILL_XRAY_AGENT_HEADER_ROUTE="$(gettext "路由辅助: 关闭")"
    # RillML native-runtime header: read-only IPC surface (never a lifecycle op).
    local rillml_status_line rillml_state
    if rillml_status_line=$(rxa_rillml_native_status 2>/dev/null); then
        rillml_state=$(rxa_manage rillml-header "${rillml_status_line}" 2>/dev/null) || rillml_state="?"
        RILL_XRAY_AGENT_HEADER_RILLML="$(gettext "RillML"): $(rxa_rillml_state_label "$rillml_state")"
    else
        RILL_XRAY_AGENT_HEADER_RILLML="$(gettext "RillML: 不可用")"
    fi
}

rxa_socket_connectable() {
    # REAL native connect() probe: a stale socket inode is never sufficient.
    rxa_manage socket-connect "${1:-}"
}

rxa_verify_live_contract() {
    # Native mode-aware contract: safe config defaults, committed mode, real
    # Runtime config IPC, per-mode units/observation and socket connect rules.
    rxa_manage verify-live
}

rxa_verify() {
    rxa_verify_live_contract
}

rxa_diagnose() {
    # Advisory-only Doctor diagnosis. Emits the deterministic diagnosis result
    # so the operator can see facts vs inference and suggested next steps.
    # Never executes host commands; canApply is always false.
    rxa_manage runtime-forward diagnose
}

rxa_status_display() {
    local state_field runtime_field
    rxa_refresh_summary
    state_field="${RILL_XRAY_AGENT_HEADER_STATE}"
    runtime_field="${RILL_XRAY_AGENT_HEADER_RUNTIME}"
    # 仅运行中的状态着绿色；关闭、未运行不加颜色（与主菜单一致）。
    if [[ -n "${Green:-}" && "${runtime_field}" == *"$(gettext "运行中")"* ]]; then
        state_field="${Green:-}${state_field}${Font:-}"
        runtime_field="${Green:-}${runtime_field}${Font:-}"
    fi
    printf '%s\n' "${state_field}"
    printf '%s\n' "${RILL_XRAY_AGENT_HEADER_MODE}"
    printf '%s\n' "${runtime_field}"
    printf '%s\n' "${RILL_XRAY_AGENT_HEADER_ROUTE}"
    printf '%s\n' "${RILL_XRAY_AGENT_HEADER_RILLML}"
}

rxa_mode_change_confirm() {
    # Explains what each work-mode switch actually changes, then asks for
    # confirmation before any unit/config mutation. RILL_XRAY_AGENT_ACCEPT_MODE_SWITCH=1
    # skips the prompt for non-interactive consumers.
    local mode="${1:-}" msg
    case "$mode" in
        normal)
            msg="$(gettext "开启 AI 智能判断后，系统将持续观测 Xray/Nginx 状态，自动诊断故障并给出处理建议。说明：自动修改功能暂不开放，当前不会自动更改系统。")"
            ;;
        observe-only)
            msg="$(gettext "切换到 AI 观察模式后，AI 仅观测和判断，不会自动修改系统，结果仅供参考。")"
            ;;
        safe-disabled)
            msg="$(gettext "安全停用后，AI 判断功能暂停，引擎保留，可随时重新开启。")"
            ;;
        *) return 64 ;;
    esac
    printf '\n%s\n' "${msg}"
    if [[ ${RILL_XRAY_AGENT_ACCEPT_MODE_SWITCH:-0} == 1 ]]; then
        return 0
    fi
    printf '%s' "$(gettext "确认切换吗？ [y/N]: ")"
    local answer
    IFS= read -r answer || answer=""
    case ${answer} in
        y|Y|yes|YES|Yes|是) return 0 ;;
        *) printf '%s\n' "$(gettext "已取消。")"; return 1 ;;
    esac
}

rxa_apply_mode_display() {
    local mode="$1" label
    label=$(rxa_mode_label "$mode")
    rxa_mode_change_confirm "$mode" || return 1
    if rxa_apply_mode "$mode"; then
        printf '%s: %s\n' "$(gettext "工作模式已切换")" "$label"
    else
        printf '%s: %s\n' "$(gettext "工作模式切换失败")" "$label" >&2
        return 1
    fi
}

rxa_verify_display() {
    if rxa_verify; then
        printf '%s\n' "$(gettext "AI 判断引擎校验通过")"
    else
        printf '%s\n' "$(gettext "AI 判断引擎校验失败，请检查后台服务和观测数据")" >&2
        return 1
    fi
}

rxa_diagnosis_summary() {
    case "${1:-}" in
        HEALTHY) gettext "Xray 相关服务运行正常，未发现近期故障" ;;
        CONFIG_CHANGED_HEALTHY) gettext "近期配置发生过变化，但当前服务与配置校验均正常" ;;
        RECOVERY_REQUIRED) gettext "Rill 内部恢复尚未完成，暂时无法进行可靠判断" ;;
        MISSING_OBSERVATION) gettext "尚无可用的观测数据，暂时无法判断" ;;
        INVALID_OBSERVATION_TIME) gettext "观测时间无效，当前证据不可用" ;;
        STALE_OBSERVATION) gettext "观测数据已过期，需要先刷新观测" ;;
        UNSAFE_PATH) gettext "检测到不安全的配置路径，需要人工检查" ;;
        BOTH_SERVICES_DOWN) gettext "Xray 与 Nginx 均未运行" ;;
        XRAY_VALIDATION_FAILED*) gettext "Xray 配置校验失败" ;;
        NGINX_VALIDATION_FAILED*) gettext "Nginx 配置校验失败" ;;
        XRAY_SERVICE_DOWN*) gettext "Xray 服务未运行" ;;
        NGINX_SERVICE_DOWN*) gettext "Nginx 服务未运行" ;;
        INSUFFICIENT_EVIDENCE) gettext "现有证据不足，暂时无法判断" ;;
        *) gettext "已生成判断结果，请结合诊断代码继续检查" ;;
    esac
}

rxa_health_label() {
    # Compact per-refresh health label for the main-menu banner. Runs the real
    # diagnosis; on failure or missing evidence it degrades to "不可用" instead
    # of fabricating a health state. Healthy states render green.
    local payload code summary
    if ! payload=$(rxa_diagnose 2>/dev/null); then
        printf '%s\n' "$(gettext "检测：不可用")"
        return 0
    fi
    code=$(rxa_manage diagnosis-fields "$payload" --health 2>/dev/null) || {
        printf '%s\n' "$(gettext "检测：不可用")"
        return 0
    }
    summary=$(rxa_diagnosis_summary "$code")
    case "$code" in
        HEALTHY|CONFIG_CHANGED_HEALTHY)
            printf '%b%s%b\n' "${Green:-}" "$(gettext "检测")：${summary}" "${Font:-}"
            ;;
        *)
            printf '%s\n' "$(gettext "检测")：${summary}"
            ;;
    esac
}

rxa_confidence_label() {
    case "${1:-}" in
        high) gettext "高" ;;
        medium) gettext "中" ;;
        low) gettext "低" ;;
        insufficient-evidence) gettext "证据不足" ;;
        *) gettext "未知" ;;
    esac
}

rxa_diagnose_display() {
    local payload fields code confidence can_apply
    if ! payload=$(rxa_diagnose); then
        printf '%s\n' "$(gettext "AI 故障诊断失败，后台服务没有返回有效结果")" >&2
        return 1
    fi
    fields=$(rxa_manage diagnosis-fields "$payload" 2>/dev/null) || {
        printf '%s\n' "$(gettext "AI 故障诊断失败，返回内容无法解析")" >&2
        return 1
    }
    code=$(sed -n '1p' <<<"$fields")
    confidence=$(sed -n '2p' <<<"$fields")
    can_apply=$(sed -n '3p' <<<"$fields")
    printf '%s: %s\n' "$(gettext "AI 判断")" "$(rxa_diagnosis_summary "$code")"
    printf '%s: %s\n' "$(gettext "判断置信度")" "$(rxa_confidence_label "$confidence")"
    printf '%s: %s\n' "$(gettext "诊断代码")" "$code"
    if [[ "$can_apply" == true ]]; then
        printf '%s\n' "$(gettext "此结果允许自动处理")"
    else
        printf '%s\n' "$(gettext "此结果仅提供判断建议，不会自动修改系统")"
    fi
}

rxa_mode_help() {
    printf '%s\n' "$(gettext "三种工作模式说明：")"
    printf '  %s\n' "$(gettext "智能判断：AI 实时诊断故障并给出处理建议。自动修改功能暂不开放，当前不会自动更改系统。")"
    printf '  %s\n' "$(gettext "观察模式：AI 仅观察和判断，不会自动修改系统，结果仅供参考。")"
    printf '  %s\n' "$(gettext "安全停用：暂停 AI 判断功能，引擎保留，可随时重新开启。")"
}

rxa_mode_menu() {
    local choice
    while true; do
        menu_submenu_begin "$(gettext "Rill Xray AI 运维助手 / 切换工作模式")"
        menu_item 1 "$(gettext "开启 AI 智能判断")"
        menu_item 2 "$(gettext "切换到 AI 观察模式")"
        menu_item 3 "$(gettext "安全停用 AI 判断")"
        menu_blank
        menu_item 4 "$(gettext "查看工作模式说明")"
        menu_blank
        menu_item 0 "$(gettext "返回")"
        menu_footer
        menu_read choice 4
        echo
        case $choice in
            0) return ;;
            1) rxa_apply_mode_display normal; menu_pause ;;
            2) rxa_apply_mode_display observe-only; menu_pause ;;
            3) rxa_apply_mode_display safe-disabled; menu_pause ;;
            4) rxa_mode_help; menu_pause ;;
        esac
    done
}

rxa_verify_diag_menu() {
    local choice
    while true; do
        menu_submenu_begin "$(gettext "Rill Xray AI 运维助手 / 校验与诊断")"
        menu_item 1 "$(gettext "校验 AI 判断引擎")"
        menu_item 2 "$(gettext "运行 AI 故障诊断")"
        menu_blank
        menu_item 0 "$(gettext "返回")"
        menu_footer
        menu_read choice 2
        echo
        case $choice in
            0) return ;;
            1) rxa_verify_display; menu_pause ;;
            2) rxa_diagnose_display; menu_pause ;;
        esac
    done
}

rxa_rillml_menu() {
    local choice
    while true; do
        menu_submenu_begin "$(gettext "Rill Xray AI 运维助手 / RillML 管理")"
        menu_row "$(gettext "RillML 预编译运行时：安装 / 升级 / 重装 / 回滚（root 操作，失败不阻塞主引擎）。")"
        menu_blank
        menu_item 1 "$(gettext "查看 RillML 状态")"
        menu_item 2 "$(gettext "安装 RillML")"
        menu_item 3 "$(gettext "升级 RillML")"
        menu_item 4 "$(gettext "重新安装 RillML")"
        menu_item 5 "$(gettext "回滚 RillML")"
        menu_blank
        menu_item 0 "$(gettext "返回")"
        menu_footer
        menu_read choice 5
        echo
        case $choice in
            0) return ;;
            1) rxa_rillml_status_display; menu_pause ;;
            2) rxa_rillml_install; menu_pause ;;
            3) rxa_rillml_upgrade; menu_pause ;;
            4) rxa_rillml_reinstall; menu_pause ;;
            5) rxa_rillml_rollback; menu_pause ;;
        esac
    done
}

rxa_menu() {
    local choice
    scripts_dir=${scripts_dir:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)}
    while true; do
        menu_submenu_begin "$(gettext "Rill Xray AI 运维助手")"
        menu_row "$(gettext "本地 AI 运维助手：实时监控 Xray/Nginx 健康，自动诊断故障并给出处理建议。")"
        menu_row "$(gettext "• 监控：实时观测服务与配置状态")"
        menu_row "$(gettext "• 诊断：定位故障原因，附置信度建议")"
        menu_row "$(gettext "• 模式：智能判断 / 仅观察 / 安全停用")"
        menu_row "$(rxa_health_label)"
        menu_blank
        menu_item 1 "$(gettext "查看 AI 判断状态")"
        menu_item 2 "$(gettext "切换工作模式")"
        menu_item 3 "$(gettext "校验与诊断")"
        menu_blank
        menu_item 4 "$(gettext "安装或修复 AI 判断引擎")"
        menu_item 5 "$(gettext "卸载 Rill AI 引擎")"
        menu_blank
        menu_item 6 "$(gettext "RillML 管理")"
        menu_blank
        menu_item 0 "$(gettext "返回")"
        menu_footer
        menu_read choice 6
        echo
        case $choice in
            0) return ;;
            1) rxa_status_display; menu_pause ;;
            2) rxa_mode_menu ;;
            3) rxa_verify_diag_menu ;;
            4) rxa_install_with_notice; menu_pause ;;
            5) bash "$(rxa_scripts_file rill_xray_agent_uninstall.sh)"; return ;;
            6) rxa_rillml_menu ;;
        esac
    done
}

rxa_dispatch() {
    case "${1:-status}" in
        status) rxa_status_json ;;
        install) rxa_install_with_notice ;;
        mode) rxa_apply_mode "${2:-}" ;;
        safe-disable) rxa_apply_mode safe-disabled ;;
        verify) rxa_verify ;;
        diagnose) rxa_diagnose ;;
        timeline) rxa_manage runtime-forward timeline ;;
        # P0-8: authority-relevant transitions MUST go through the root policy.
        # routeStage is a three-party transaction (root policy + configured
        # preference + Runtime shadow); auto confirm/revoke and fuse ack go
        # through the root-policy helper which bumps executionEpoch.
        routeStage) rxa_apply_route_stage "${2:-}" ;;
        autoStatus) rxa_auto_status ;;
        autoConfirm) rxa_apply_auto_confirm ;;
        autoRevoke) rxa_apply_auto_revoke ;;
        fuseAck) rxa_acknowledge_fuse ;;
        uninstall) bash "$(rxa_scripts_file rill_xray_agent_uninstall.sh)" ;;
        # RillML native runtime: read-only status over IPC; lifecycle ops are
        # root-only (never proxied through the Runtime, §P0-16).
        rillmlStatus) rxa_rillml_native_status ;;
        rillml-status) rxa_rillml_status_display ;;
        rillml-install) rxa_rillml_install ;;
        rillml-upgrade) rxa_rillml_upgrade ;;
        rillml-reinstall) rxa_rillml_reinstall ;;
        rillml-rollback) rxa_rillml_rollback ;;
        *) return 64 ;;
    esac
}
