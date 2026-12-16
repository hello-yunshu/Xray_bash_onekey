#!/usr/bin/env bash
set -euo pipefail
bash -n install.sh
if grep -RIl --exclude-dir=.git 'raw.githubusercontent.com/hello-yunshu/Xray_bash_onekey/main/install.sh' README.md i18n/languages/*/README.md 2>/dev/null | grep -q .; then
    echo 'production README still points at mutable main/install.sh' >&2
    exit 1
fi
grep -Fq 'github.com/hello-yunshu/Xray_bash_onekey/releases/latest/download/install.sh' README.md
for readme in README.md i18n/languages/*/README.md; do
    grep -Fq 'github.com/hello-yunshu/Xray_bash_onekey/releases/latest/download/install.sh' "$readme" || {
        echo "production README does not use latest Release installer: $readme" >&2
        exit 1
    }
done
# Production dependency scan: no optional scanner may turn a real Gate into a
# false green. grep is part of the runner baseline; only exit 1 means no match.
mutable_main_pattern='raw\.githubusercontent\.com/hello-yunshu/Xray_bash_onekey/main/|github\.com/hello-yunshu/Xray_bash_onekey/raw/main/|github\.com/hello-yunshu/Xray_bash_onekey/releases/latest/download|rill-xray-agent/main'
if scan_output=$(grep -REn "${mutable_main_pattern}" install.sh scripts repository_files/rill_integration 2>&1); then
    echo "production runtime still depends on mutable content:${scan_output}" >&2
    exit 1
else
    scan_rc=$?
    if [[ ${scan_rc} -ne 1 ]]; then
        echo "mutable-main production scan failed (grep rc=${scan_rc}); refusing a false green" >&2
        exit 1
    fi
fi
scan_fixture_dir=$(mktemp -d)
# D08: the manager drives the native binaries. Extract them from the frozen
# bundle so guards, legacy-candidate probes and UI rendering run against the
# real production executables instead of a Python module.
native_dir=$(mktemp -d)
tar -xzf assets/rill-xray-agent-xray-bundle.tar.gz -C "${native_dir}" \
  assets/zig/x86_64-linux-musl/bin
export RILL_XRAY_AGENT_MANAGE="${native_dir}/assets/zig/x86_64-linux-musl/bin/rill-xray-agent-manage"
export RILL_XRAY_AGENT_ROOT_POLICY="${native_dir}/assets/zig/x86_64-linux-musl/bin/rill-xray-agent-root-policy"
export RILL_XRAY_AGENT_OBSERVER="${native_dir}/assets/zig/x86_64-linux-musl/bin/rill-xray-agent-observer"
trap 'rm -rf "${scan_fixture_dir}" "${native_dir}"' EXIT
printf '%s\n' 'https://raw.githubusercontent.com/hello-yunshu/Xray_bash_onekey/main/install.sh' > "${scan_fixture_dir}/fixture"
if grep -REn "${mutable_main_pattern}" "${scan_fixture_dir}/fixture" >/dev/null 2>&1; then
    echo 'PASS: mutable-main scanner detects a fixture match'
else
    echo 'mutable-main scanner failed to detect a fixture match' >&2
    exit 1
fi
if grep -REn "${mutable_main_pattern}" "${scan_fixture_dir}/missing" >/dev/null 2>&1; then
    echo 'mutable-main scanner unexpectedly accepted a missing scan target' >&2
    exit 1
else
    scan_rc=$?
    if [[ ${scan_rc} -eq 2 ]]; then
        echo 'PASS: mutable-main scanner errors fail closed'
    else
        echo "mutable-main scanner error test returned unexpected rc=${scan_rc}" >&2
        exit 1
    fi
fi
grep -Fq 'rxa_reconcile_release_if_needed' install.sh
grep -Fq 'rxa_auto_confirmation_is_revoked' install.sh
grep -Fq 'rxa_reload_manager' install.sh
bash -n scripts/rill_xray_agent_manager.sh
bash -n scripts/rill_xray_agent_install.sh
bash -n scripts/rill_xray_agent_uninstall.sh
bash -n scripts/rill_xray_agent_verify.sh
bash -n install.sh
grep -q 'menu_item 9 "$(gettext "Rill Xray AI 运维助手")"' install.sh
grep -Fq -- '--rill-agent-install) rxa_dispatch install' install.sh
grep -q -- '--rill-agent-status' install.sh
grep -q '^RILL_XRAY_AGENT_INTEGRATION_SCHEMA=' install.sh
# P0-5: updates download to a candidate, validate, then atomically replace.
grep -Fq 'install.sh.rxa-candidate.$$' install.sh
grep -Fq 'rxa_download_main_candidate "${_candidate}"' install.sh
grep -Fq 'rxa_replace_main_candidate "${_candidate}" "${idleleo}"' install.sh
grep -Fq 'rxa_candidate_guard "${candidate}"' install.sh
grep -q 'rxa_candidate_guard()' install.sh
grep -q 'rxa_candidate_guard()' scripts/rill_xray_agent_manager.sh

# R6: Route Assist / Bounded Auto are fully implemented but LOCKED in the
# production release. The apply chain (spool + root executor + release
# manifest) is wired yet gated: install provisions the spool, enables the
# apply path and locks the manifest; uninstall removes them; verify checks
# them; the manifest holds supported=true / released=false.
grep -Fq 'rill-xray-agent-apply.path' scripts/rill_xray_agent_install.sh
grep -Fq 'systemctl enable --now rill-xray-agent-apply.path' scripts/rill_xray_agent_install.sh
grep -Fq '/var/spool/rill-xray-agent-apply' scripts/rill_xray_agent_install.sh
grep -Fq 'chown root:rill-xray-agent /var/spool/rill-xray-agent-apply' scripts/rill_xray_agent_install.sh
grep -Fq 'chmod 2770 /var/spool/rill-xray-agent-apply' scripts/rill_xray_agent_install.sh
grep -Fq 'release-capabilities.json' scripts/rill_xray_agent_install.sh
grep -Fq 'chmod 0640' scripts/rill_xray_agent_install.sh
grep -Fq '/var/spool/rill-xray-agent-apply' scripts/rill_xray_agent_uninstall.sh
grep -Fq 'rill-xray-agent-apply.service' scripts/rill_xray_agent_uninstall.sh
grep -Fq 'rill-xray-agent-apply.path' scripts/rill_xray_agent_uninstall.sh
grep -Fq 'rill-xray-agent-apply' scripts/rill_xray_agent_verify.sh
grep -Fq 'release-capabilities.json' scripts/rill_xray_agent_verify.sh
# The unprivileged Runtime may stage an ApplyRequest into the spool; the root
# oneshot re-reads the CURRENT manifest and never trusts the request.
grep -Fq '/var/spool/rill-xray-agent-apply' systemd/rill-xray-agent-runtime.service
grep -Fq '/var/spool/rill-xray-agent-apply' systemd/rill-xray-agent-apply.service
grep -Fq 'PathChanged=/var/spool/rill-xray-agent-apply/apply.json' systemd/rill-xray-agent-apply.path
grep -Fq 'User=root' systemd/rill-xray-agent-apply.service
# Production release manifest: SUPPORTED but NOT released (locked).
grep -Fq '"supported": true' rill_payload/share/release-capabilities.json
grep -Fq '"released": false' rill_payload/share/release-capabilities.json
grep -Fq 'routeAssist' rill_payload/share/release-capabilities.json
grep -Fq 'boundedAuto' rill_payload/share/release-capabilities.json
# The payload carries the full locked route-assist implementation as native
# code: ten entrypoints per supported triple inside the bundle, and no Python
# implementation or launcher anywhere in the payload.
test ! -d rill_payload/python
test ! -e scripts/rill_xray_agent_observe.py
python3 - <<'PY'
import tarfile
ENTRIES = ["rill-xray-agent", "rill-xray-agent-agent", "rill-xray-agent-apply",
           "rill-xray-agent-auto-evaluate", "rill-xray-agent-install",
           "rill-xray-agent-manage", "rill-xray-agent-observer",
           "rill-xray-agent-rillml", "rill-xray-agent-root-policy",
           "rill-xray-agent-runtime"]
with tarfile.open("assets/rill-xray-agent-xray-bundle.tar.gz") as tar:
    members = {m.name: m for m in tar.getmembers()}
    for triple in ("x86_64-linux-musl", "aarch64-linux-musl", "arm-linux-musleabihf"):
        for entry in ENTRIES:
            path = f"assets/zig/{triple}/bin/{entry}"
            assert path in members, f"bundle is missing {path}"
            assert members[path].isfile(), path
            assert members[path].mode & 0o111, f"not executable: {path}"
    python_payload = [n for n in members
                      if n.startswith("rill_payload/") and n.endswith(".py")]
    assert not python_payload, f"python payload in bundle: {python_payload[:5]}"
print("native bundle layout ok")
PY

# An older installed manager probes the new integration block with only
# menu_pause() available.  Exercise that exact manager -> candidate path: the
# new fallback menu must not loop on missing UI helpers, and expected negative
# uninstall probes must not leak alarming messages to the user's terminal.
# Keep the timeout so a regression fails quickly instead of hanging CI.
if ! python3 - "${PWD}/scripts/rill_xray_agent_manager.sh" "${PWD}/install.sh" <<'PY'
import os
import subprocess
import sys
import tempfile

manager, candidate = sys.argv[1:]
candidate_text = open(candidate, encoding="utf-8").read()
# Guards before the capability-floor release used these exact static anchors.
# Keep them inert but recognizable so a direct upgrade from those releases is
# not falsely rejected before the semantic probe can even run.
if "\nRILL_XRAY_AGENT_INTEGRATION_SCHEMA=1\n" not in "\n" + candidate_text:
    raise SystemExit("legacy schema-1 candidate anchor missing")
if 'menu_item 9 "Rill Xray Agent"' not in candidate_text:
    raise SystemExit("legacy menu candidate anchor missing")
with tempfile.TemporaryDirectory() as root:
    env = os.environ.copy()
    env.update({
        "RILL_XRAY_AGENT_HOME": os.path.join(root, "etc-rill"),
        "RILL_XRAY_AGENT_MANAGER": os.path.join(root, "etc-rill", "scripts", "manager.sh"),
        "RILL_XRAY_AGENT_STATE": os.path.join(root, "state"),
        "RILL_XRAY_AGENT_CONFIG": os.path.join(root, "config.json"),
        "_TEST_MODE": "1",
    })
    completed = subprocess.run(
        ["bash", "-c", 'source "$1"; rxa_candidate_guard "$2"', "_", manager, candidate],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=5,
        check=False,
    )
    if completed.returncode != 0:
        raise SystemExit(
            f"legacy candidate probe failed rc={completed.returncode}: {completed.stderr}"
        )
    if completed.stdout or completed.stderr:
        raise SystemExit(
            "legacy candidate probe leaked output: "
            + completed.stdout
            + completed.stderr
        )
PY
then
    echo 'legacy Rill candidate-guard compatibility failed' >&2
    exit 1
fi

# User-facing Rill copy describes product concepts instead of mechanically
# translating implementation class names. Protocol values remain unchanged.
localized_output="$({
    gettext() { printf '%s' "$1"; }
    # shellcheck source=/dev/null
    source scripts/rill_xray_agent_manager.sh
    rxa_status_json() { printf '%s\n' '{"mode":"observe-only"}'; }
    rxa_systemctl() { return 0; }
    rxa_get() { [[ ${1:-} == routeStage ]] && printf '%s\n' observe; }
    rxa_refresh_summary
    rxa_status_display
    menu_submenu_begin() { printf 'TITLE:%s\n' "$1"; }
    menu_item() { printf 'ITEM:%s\n' "$2"; }
    menu_row() { :; }
    menu_blank() { :; }
    menu_footer() { :; }
    menu_read() { printf -v "$1" '%s' 0; }
    rxa_menu
    # Secondary menus are rendered on their own screens; render them too so
    # the label assertions below cover every reachable option.
    rxa_mode_menu
    rxa_verify_diag_menu
} 2>&1)"
grep -Fq 'AI 判断: 仅观察' <<<"${localized_output}"
grep -Fq '工作模式: 仅观察' <<<"${localized_output}"
grep -Fq '服务: 运行中' <<<"${localized_output}"
grep -Fq '路由辅助: 关闭' <<<"${localized_output}"
if grep -Eq '代理:|运行时:|Route:|Assist' <<<"${localized_output}"; then
    echo 'Rill UI contains an ambiguous or mechanically translated label' >&2
    exit 1
fi
for label in '查看 AI 判断状态' '安装或修复 AI 判断引擎' '开启 AI 智能判断' \
    '切换到 AI 观察模式' '安全停用 AI 判断' '校验 AI 判断引擎' \
    '运行 AI 故障诊断' '卸载 Rill AI 引擎'; do
    grep -Fq "ITEM:${label}" <<<"${localized_output}"
done

diagnosis_output="$({
    gettext() { printf '%s' "$1"; }
    # shellcheck source=/dev/null
    source scripts/rill_xray_agent_manager.sh
    rxa_diagnose() {
        printf '%s\n' '{"result":{"diagnosisCode":"HEALTHY","confidenceBand":"high","canApply":false}}'
    }
    rxa_diagnose_display
})"
grep -Fq 'AI 判断: Xray 相关服务运行正常，未发现近期故障' <<<"${diagnosis_output}"
grep -Fq '判断置信度: 高' <<<"${diagnosis_output}"
grep -Fq '此结果仅提供判断建议，不会自动修改系统' <<<"${diagnosis_output}"

# Installation is explicitly opt-in because the AI judgment engine is still
# in testing. A blank/default response must fail closed.
set +e
install_notice_output="$({
    gettext() { printf '%s' "$1"; }
    # shellcheck source=/dev/null
    source scripts/rill_xray_agent_manager.sh
    printf '\n' | rxa_install_testing_confirm
} 2>&1)"
install_notice_rc=$?
set -e
[[ ${install_notice_rc} -ne 0 ]]
grep -Fq '目前仍处于测试阶段' <<<"${install_notice_output}"
grep -Fq '不能保证完全无故障' <<<"${install_notice_output}"
grep -Fq '默认仅启用 AI 观察模式' <<<"${install_notice_output}"
grep -Fq '已取消安装' <<<"${install_notice_output}"

{
    gettext() { printf '%s' "$1"; }
    # shellcheck source=/dev/null
    source scripts/rill_xray_agent_manager.sh
    RILL_XRAY_AGENT_ACCEPT_TEST_RISK=1 rxa_install_testing_confirm >/dev/null
}
# P0-6: mode switch is a four-party transaction with verification and rollback.
grep -q 'rxa_observe_fresh' scripts/rill_xray_agent_manager.sh
grep -q 'rxa_verify_runtime_mode' scripts/rill_xray_agent_manager.sh
grep -Fq 'rxa_runtime mode "$old"' scripts/rill_xray_agent_manager.sh
# P0-7: observation reads the real host Xray configuration through the fixed
# native observer entry (no Python observer ships any more).
grep -Fq 'PathChanged=/etc/idleleo/conf/xray/config.json' systemd/rill-xray-agent-xray-observe.path
grep -Fq 'Environment=RILL_XRAY_HOST_ROOT=/etc/idleleo' systemd/rill-xray-agent-xray-observe.service
grep -Fq 'ExecStart=/opt/rill-xray-agent/bin/rill-xray-agent-observer' systemd/rill-xray-agent-xray-observe.service
grep -Fq 'rxa_observer_bin' install.sh
# P0-4: root observer emits the safe route-topology projection; the Runtime
# only consumes the projection (READ-ONLY), never the raw Xray config.
grep -Fq 'ReadOnlyPaths=' systemd/rill-xray-agent-runtime.service
grep -Fq '/var/lib/rill-xray-agent-xray' systemd/rill-xray-agent-runtime.service
grep -Fq 'topologyPath' rill_payload/config/default.json
grep -Fq 'route-topology.json' rill_payload/config/default.json
# P0-x: two-phase uninstall contract (prepare -> commit/abort).
grep -q 'rxa_uninstall_prepare()' scripts/rill_xray_agent_uninstall.sh
grep -q 'rxa_uninstall_remove_rill()' scripts/rill_xray_agent_uninstall.sh
grep -q 'rxa_uninstall_verify_host()' scripts/rill_xray_agent_uninstall.sh
grep -q 'rxa_uninstall_mark()' scripts/rill_xray_agent_uninstall.sh
grep -q 'rxa_uninstall_commit()' scripts/rill_xray_agent_uninstall.sh
grep -q 'rxa_uninstall_abort()' scripts/rill_xray_agent_uninstall.sh
grep -Fq -- '--purge' scripts/rill_xray_agent_uninstall.sh
grep -Fq 'rxa_uninstall_finish_if_present "$rxa_uninstall_rc"' install.sh
grep -Fq 'rxa_uninstall_prepare' install.sh
grep -Fq 'uninstall_xray || rxa_uninstall_rc=1' install.sh
grep -Fq 'uninstall_nginx --force || rxa_uninstall_rc=1' install.sh
grep -Fq 'exit "$?"' install.sh
bash .github/test/test_rill_xray_agent_uninstall.sh
# P1-1: real-implementation durable intent writer tests (prepared/commit/
# abort persistence failure + ordering; never mocks the durable writer).
bash .github/test/test_rill_uninstall_durability.sh
# R6 delivery: current bootstrap consumes current bundled asset (SHA-match,
# extraction, root members, staged installer + config invariants). The
# installer requires EUID 0, so escalate like test_nginx_security.sh. The OI
# regression never replaces this mandatory delivery proof.
if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    bash .github/test/test_rill_bootstrap_delivery.sh
else
    sudo bash .github/test/test_rill_bootstrap_delivery.sh
fi
# P0-6: mode-aware host health check (only required components are checked).
bash .github/test/test_rill_xray_agent_healthy.sh
echo 'Rill Xray Agent host integration checks passed'
