# -*- coding: utf-8 -*-
"""A-301 … A-434 对等行 + Go 独有行。"""
FULL = "FULL_EQUIVALENT"; BETTER = "FULL_BETTER"; PARTIAL = "PARTIAL"
MISSING = "MISSING"; INTENT = "INTENTIONAL_DIFFERENCE"; UNVER = "UNVERIFIED"
ROWS = []

def R(cat, name, b_entry, b_src, b_act, g_entry, g_src, g_diff, impact, verify,
      result, evidence, sev, fix, retest, baseline="A+B", go_only="否", aids=None, also=None):
    ROWS.append(dict(
        分类=cat, 功能名称=name, Bash入口命令=b_entry, Bash源码位置=b_src,
        Bash默认行为=b_act, Go入口命令=g_entry, Go源码位置=g_src, Go默认行为差异=g_diff,
        用户影响=impact, 验证方式=verify, 结果=result, 证据引用=evidence, 严重级别=sev,
        修复提交=fix, 复测结果=retest, 基线来源=baseline, Go独有=go_only,
        对应Bash清单=aids or [], also_appears_in=also or []))

# ============ ENV_VAR (部分 2) ============
R("ENV_VAR", "环境变量 GO_ENTRY", "IDLELEO_GO_ENTRY", "install.sh:env:IDLELEO_GO_ENTRY",
  "记录/覆写 Go 管理器入口路径。", "（无等价）", "—",
  "Go 入口路径由二进制自身解析，不接受该 env 覆写。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：入口路径内置", aids=["A-301"])
R("ENV_VAR", "环境变量 NGINX_CACHE", "IDLELEO_NGINX_CACHE", "install.sh:env:IDLELEO_NGINX_CACHE",
  "Nginx 下载缓存目录覆写。",
  "IDLELEO_NGINX_CACHE", "internal/nginx/artifact.go",
  "Go 显式识别并覆写 Nginx 缓存目录。", "无感知退化。", "源码核对 env 查找。",
  FULL, "本轮源码核对 internal/nginx/artifact.go", "N/A", "—", "源码核对通过", aids=["A-302"])
R("ENV_VAR", "环境变量 RELEASE_CACHE", "IDLELEO_RELEASE_CACHE", "install.sh:env:IDLELEO_RELEASE_CACHE",
  "发布下载缓存目录覆写。", "（无等价）", "—",
  "Go 缓存目录由 host paths 定义，不接受该 env 覆写。", "缓存目录覆写不迁移（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：缓存目录内置", aids=["A-303"])
R("ENV_VAR", "环境变量 TEST_NATIVE_ACME", "IDLELEO_TEST_NATIVE_ACME", "install.sh:env:IDLELEO_TEST_NATIVE_ACME",
  "测试期强制原生 ACME 路径。", "（无等价）", "—",
  "Go 测试经夹具/沙箱；无该测试 env。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：测试走夹具", aids=["A-304"])
R("ENV_VAR", "环境变量 UPDATE_LOCK_HELD", "IDLELEO_UPDATE_LOCK_HELD", "install.sh:env:IDLELEO_UPDATE_LOCK_HELD",
  "标记更新锁已持有（避免重复加锁）。",
  "IDLELEO_UPDATE_LOCK_HELD", "internal/componentupdate",
  "Go 显式识别持锁标记。", "无感知退化。", "源码核对 env 查找。",
  FULL, "本轮源码核对 internal/componentupdate", "N/A", "—", "源码核对通过", aids=["A-305"])
R("ENV_VAR", "环境变量 VERSIONS_PUBKEY_FILE", "IDLELEO_VERSIONS_PUBKEY_FILE", "install.sh:env:IDLELEO_VERSIONS_PUBKEY_FILE",
  "版本清单公钥文件覆写。",
  "IDLELEO_RELEASE_PUBKEY_FILE", "internal/release/signature.go",
  "Go 对应变量名不同（IDLELEO_RELEASE_PUBKEY_FILE），功能等价：公钥文件覆写。", "变量名变更，功能对等。", "源码核对 env 查找。",
  FULL, "本轮源码核对 internal/release/signature.go", "N/A", "—", "源码核对通过", aids=["A-306"])
R("ENV_VAR", "环境变量 LOGROTATE_CONFIG_PATH", "LOGROTATE_CONFIG_PATH", "install.sh:env:LOGROTATE_CONFIG_PATH",
  "logrotate 主配置路径覆写。", "（无等价）", "—",
  "Go 未见 logrotate 配置路径 env。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：无 logrotate env", aids=["A-307"])
R("ENV_VAR", "环境变量 LOGROTATE_DROPIN_DIR", "LOGROTATE_DROPIN_DIR", "install.sh:env:LOGROTATE_DROPIN_DIR",
  "logrotate drop-in 目录覆写。", "（无等价）", "—",
  "同上。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：无 logrotate env", aids=["A-308"])
R("ENV_VAR", "环境变量 DESTDIR", "DESTDIR", "install.sh:env:DESTDIR",
  "安装/卸载目标根目录（测试用）。", "（无等价；Go 用 --root 沙箱）", "—",
  "Go 沙箱由 --root 提供；DESTDIR 不迁移（R11 批准项）。", "测试目录模型不同。", "R11 批准记录。",
  INTENT, "15-P2-P3-FINAL-DISPOSITIONS R11; 本轮源码核对", "P3", "—", "已核对：--root 沙箱替代", aids=["A-309"])
R("ENV_VAR", "环境变量 RESTORE_ROOT", "RESTORE_ROOT", "install.sh:env:RESTORE_ROOT",
  "恢复操作目标根目录。", "（无等价；Go 用 --root）", "—",
  "恢复根由 --root 指定；RESTORE_ROOT 不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：--root 替代", aids=["A-310"])
R("ENV_VAR", "环境变量 XRAY_CANDIDATE_INSTALLER_REF", "XRAY_CANDIDATE_INSTALLER_REF", "install.sh:env:XRAY_CANDIDATE_INSTALLER_REF",
  "候选安装器引用覆写。", "（无等价）", "—",
  "Go 候选版本由发布清单派生；该候选安装器 env 不迁移。", "候选来源模型不同。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：候选走清单", aids=["A-311"])
R("ENV_VAR", "环境变量 XRAY_CANDIDATE_INSTALLER_SHA256", "XRAY_CANDIDATE_INSTALLER_SHA256", "install.sh:env:XRAY_CANDIDATE_INSTALLER_SHA256",
  "候选安装器摘要覆写。", "（无等价）", "—",
  "摘要校验来自清单；该 env 不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：摘要走清单", aids=["A-312"])
R("ENV_VAR", "环境变量 XRAY_CANDIDATE_INSTALLER_VERSION", "XRAY_CANDIDATE_INSTALLER_VERSION", "install.sh:env:XRAY_CANDIDATE_INSTALLER_VERSION",
  "候选安装器版本覆写。", "（无等价）", "—",
  "版本由清单解析；该 env 不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：版本走清单", aids=["A-313"])
R("ENV_VAR", "环境变量 XRAY_QUALIFICATION_MODE", "XRAY_QUALIFICATION_MODE", "install.sh:env:XRAY_QUALIFICATION_MODE",
  "资格校验模式开关。", "（无等价）", "—",
  "Go 资格/校验走代码路径与测试夹具；该 env 不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：资格模式走夹具", aids=["A-314"])
R("ENV_VAR", "环境变量 XRAY_VERSIONS_FILE", "XRAY_VERSIONS_FILE", "install.sh:env:XRAY_VERSIONS_FILE",
  "本地版本清单文件覆写。", "（无等价）", "—",
  "Go 清单走渠道；本地文件 env 不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：清单走渠道", aids=["A-315"])
R("ENV_VAR", "环境变量 SHELL_RELEASE_BASE_OVERRIDE", "SHELL_RELEASE_BASE_OVERRIDE", "install.sh:env:SHELL_RELEASE_BASE_OVERRIDE",
  "脚本发布基址覆写。", "（无等价）", "—",
  "Go 发布基址由 release 渠道配置；该 env 不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：发布基址走渠道", aids=["A-316"])
R("ENV_VAR", "环境变量 TMPDIR", "TMPDIR", "install.sh:env:TMPDIR",
  "临时目录覆写。", "（无等价；Go 用系统临时目录）", "—",
  "Go 临时目录用 os.TempDir()；TMPDIR 不主动读取。", "临时目录覆写能力弱化。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：临时目录走系统", aids=["A-317"])
R("ENV_VAR", "环境变量 WS_BACKEND_LISTEN_ADDR", "WS_BACKEND_LISTEN_ADDR", "install.sh:env:WS_BACKEND_LISTEN_ADDR",
  "ONLY/TLS 后端入站监听地址覆写。",
  "xray install --listen（flag，非 env）", "internal/xraycfg/xraycfg.go:339-349",
  "监听地址经 --listen 传入；Bash env 覆写在 Go 侧无对应环境变量。", "脚本化 env 覆写缺失，需改用 flag。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/xraycfg/xraycfg.go:339-349", "P3", "—", "未复测：监听覆写待隔离环境验证", aids=["A-318"])
R("ENV_VAR", "环境变量 FW_RULES_V4/V6", "FW_RULES_V4 / FW_RULES_V6", "install.sh:env:FW_RULES_V4 / FW_RULES_V6",
  "托管防火墙规则基线覆写。", "（无等价）", "—",
  "Go 托管规则由 host 基线生成；env 覆写不迁移。", "规则基线覆写不迁移（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：规则基线内置", aids=["A-319"])
R("ENV_VAR", "环境变量 FW_SYSCONF_DIR", "FW_SYSCONF_DIR", "install.sh:env:FW_SYSCONF_DIR",
  "防火墙系统配置目录覆写。", "（无等价）", "—", "同上。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：目录内置", aids=["A-320"])
R("ENV_VAR", "环境变量 BASELINE_RULE_KEYS", "BASELINE_RULE_KEYS", "install.sh:env:BASELINE_RULE_KEYS",
  "基线规则键集覆写。", "（无等价）", "—", "同上。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：基线内置", aids=["A-321"])
R("ENV_VAR", "环境变量 _MANAGED_FW_IPV6", "_MANAGED_FW_IPV6", "install.sh:env:_MANAGED_FW_IPV6",
  "托管 IPv6 规则标记。", "（无等价）", "—", "同上。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：IPv6 托管内部状态", aids=["A-322"])
R("ENV_VAR", "环境变量 FAKE_ACTIVE / FAKE_LISTEN", "FAKE_ACTIVE / FAKE_LISTEN", "install.sh:env:FAKE_ACTIVE / FAKE_LISTEN",
  "测试用伪造 active/监听状态。", "（无等价；容器直连 PID 模式）", "—",
  "Go 容器模式用真实 PID 文件；伪造状态 env 不迁移。", "测试仿真模型不同。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：容器走 PID 模式", aids=["A-323"])
R("ENV_VAR", "环境变量 RILL_CANDIDATE_GUARD_RC/STAGE/VERSION", "RILL_CANDIDATE_GUARD_RC/STAGE/VERSION",
  "install.sh:env:RILL_CANDIDATE_GUARD_RC/STAGE/VERSION",
  "Rill 候选守卫测试覆写。", "（无等价）", "—",
  "候选守卫在外部 bundle；Go 侧无对应 env。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：守卫在外部 bundle", aids=["A-324"])
R("ENV_VAR", "环境变量 RILL_UPDATE_CANDIDATE_ERROR", "RILL_UPDATE_CANDIDATE_ERROR",
  "install.sh:env:RILL_UPDATE_CANDIDATE_ERROR",
  "测试用注入候选更新失败。", "（无等价）", "—",
  "Go 无失败注入 env；测试经夹具。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：失败注入走夹具", aids=["A-325"])
R("ENV_VAR", "环境变量 RILL_NATIVE_HELPER_MIN_VERSION", "RILL_NATIVE_HELPER_MIN_VERSION",
  "install.sh:env:RILL_NATIVE_HELPER_MIN_VERSION",
  "原生辅助最低版本覆写。", "（无等价）", "—",
  "版本下限在外部 bundle；Go 侧无 env。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：版本下限外部承担", aids=["A-326"])
R("ENV_VAR", "环境变量 LANG/LC_MESSAGES/LC_ALL/LC_CTYPE", "LANG / LC_MESSAGES / LC_ALL / LC_CTYPE",
  "install.sh:env:LANG / LC_MESSAGES / LC_ALL / LC_CTYPE",
  "界面语言由区域环境变量决定。",
  "--lang / language.conf", "internal/cli/language.go; B-152",
  "Go 语言偏好落 language.conf；区域 env 不作为主语言来源（功能等价：可设语言）。", "语言选择模型不同，能力对等。", "源码核对 B-152。",
  FULL, "B_GO B-152", "N/A", "—", "源码核对通过", aids=["A-327"])
R("ENV_VAR", "环境变量 TEXTDOMAIN/TEXTDOMAINDIR", "TEXTDOMAIN / TEXTDOMAINDIR",
  "install.sh:env:TEXTDOMAIN / TEXTDOMAINDIR",
  "gettext 域与目录覆写。", "（无等价；Go 内建消息目录）", "—",
  "Go 用内建 user_messages.json；gettext env 不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：消息目录内建", aids=["A-328"])
R("ENV_VAR", "环境变量 HOME/ID/INS/UUID/UUID5_", "HOME / ID / INS / UUID / UUID5_",
  "install.sh:env:HOME / ID / INS / UUID / UUID5_",
  "脚本内部会话变量。", "（无等价）", "—",
  "Go 会话状态在进程内/metadata；这些 shell 内部变量不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：会话状态内部化", aids=["A-329"])
R("ENV_VAR", "环境变量 APT_LOCK_FILES", "APT_LOCK_FILES", "install.sh:env:APT_LOCK_FILES",
  "APT 锁文件列表覆写。", "（无等价；Go 不跑包管理器）", "—",
  "Go 不运行 apt；无 APT 锁概念。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：不跑包管理器", aids=["A-330"])
R("ENV_VAR", "环境变量 _PURE_READONLY", "_PURE_READONLY", "install.sh:env:_PURE_READONLY",
  "纯只读模式开关。", "（部分：只读命令 + 写入闸门）", "—",
  "Go 只读命令不持锁；写入需闸门；_PURE_READONLY env 不迁移。", "只读模型不同。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：只读路径不持锁", aids=["A-331"])
R("ENV_VAR", "环境变量 _XRAY_*_READY/_LOOKUP_RESULT", "_XRAY_*_READY / _XRAY_LOOKUP_RESULT",
  "install.sh:env:_XRAY_*_READY / _XRAY_LOOKUP_RESULT",
  "进程内部探测结果缓存。", "（无等价）", "—",
  "Go 探测结果在进程内/状态文件；shell 内部缓存变量不迁移。", "不适用（R11 类）。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：探测结果内部化", aids=["A-332"])
R("ENV_VAR", "环境变量 _XRAY_UI_LANG/MENU_BOX_WIDTH/COLUMNS", "_XRAY_UI_LANG / MENU_BOX_WIDTH / COLUMNS",
  "install.sh:env:_XRAY_UI_LANG / MENU_BOX_WIDTH / COLUMNS",
  "UI 语言/框宽/列宽会话变量。",
  "（部分：终端宽度探测；COLUMNS 环境可读）", "internal/cli",
  "Go 菜单按终端宽度探测；MENU_BOX_WIDTH/UI_LANG 内部变量不迁移。", "UI 布局调参能力部分缺失。", "源码核对。",
  INTENT, "R11 批准口径；本轮源码核对", "P3", "—", "已核对：布局自动探测", aids=["A-333"])

# ============ SYSTEMD_UNIT ============
R("SYSTEMD_UNIT", "xray.service 单元", "xray.service", "install.sh:enable_process_systemd@9250",
  "Xray 主服务 systemd 单元（ExecStart/重载/重启策略）。",
  "runtime systemd_xray Apply", "internal/runtime/systemd_xray.go:22; B-123",
  "受管 Xray 单元 Apply 并校验 active。", "无感知退化。", "源码核对 B-123。",
  FULL, "B_GO B-123", "N/A", "—", "源码核对通过", aids=["A-334"])
R("SYSTEMD_UNIT", "nginx.service 单元", "nginx.service", "install.sh:nginx_install@7165",
  "受管 Nginx 前端服务 systemd 单元。",
  "runtime Nginx 单元", "internal/runtime; B-124",
  "受管 Nginx 单元 Apply。", "无感知退化。", "源码核对 B-124。",
  FULL, "B_GO B-124", "N/A", "—", "源码核对通过", aids=["A-335"])
R("SYSTEMD_UNIT", "rill-xray-agent-runtime.service", "rill-xray-agent-runtime.service",
  "systemd/rill-xray-agent-runtime.service",
  "Rill 运行时 agent 单元。",
  "rill 外部 agent 单元（B-128）", "internal/runtime; B-128",
  "Rill agent 单元由外部 bundle 落盘；Go 编排安装。", "单元文件外部承担。", "源码核对 B-128。",
  PARTIAL, "B_GO B-128", "P3", "—", "未复测：Rill 单元待 Rill 环境验证", aids=["A-336"])
R("SYSTEMD_UNIT", "rill-xray-agent-agent.service", "rill-xray-agent-agent.service",
  "systemd/rill-xray-agent-agent.service",
  "Rill agent 守护单元。",
  "rill 外部 agent 单元（B-128）", "internal/runtime; B-128",
  "同上，单元由外部 bundle 落盘。", "单元文件外部承担。", "源码核对 B-128。",
  PARTIAL, "B_GO B-128", "P3", "—", "未复测：Rill 单元待 Rill 环境验证", aids=["A-337"])
R("SYSTEMD_UNIT", "xray-observe.service/.path/.timer", "xray-observe.service/.path/.timer",
  "systemd/rill-xray-agent-xray-observe.*",
  "Xray 观察观察路径/定时器单元。",
  "rill 外部 observer 单元（B-128）", "internal/runtime; B-128",
  "观察单元由外部 bundle 落盘。", "单元文件外部承担。", "源码核对 B-128。",
  PARTIAL, "B_GO B-128", "P3", "—", "未复测：observer 单元待 Rill 环境验证", aids=["A-338"])
R("SYSTEMD_UNIT", "apply.service/.path", "apply.service/.path",
  "systemd/rill-xray-agent-apply.*",
  "变更应用路径单元。",
  "rill 外部 apply 单元（B-128）", "internal/runtime; B-128",
  "apply 单元由外部 bundle 落盘。", "单元文件外部承担。", "源码核对 B-128。",
  PARTIAL, "B_GO B-128", "P3", "—", "未复测：apply 单元待 Rill 环境验证", aids=["A-339"])
R("SYSTEMD_UNIT", "auto-evaluate.service/.path", "auto-evaluate.service/.path",
  "systemd/rill-xray-agent-auto-evaluate.*",
  "自动评估路径单元。",
  "rill 外部 evaluate 单元（B-128）", "internal/runtime; B-128",
  "evaluate 单元由外部 bundle 落盘。", "单元文件外部承担。", "源码核对 B-128。",
  PARTIAL, "B_GO B-128", "P3", "—", "未复测：evaluate 单元待 Rill 环境验证", aids=["A-340"])

# ============ CONTAINER ============
R("CONTAINER", "Dockerfile 构建", "Dockerfile 构建", "docker/Dockerfile:146",
  "容器镜像构建（含管理器/脚本/依赖/入口）。",
  "容器镜像构建", "internal/container/runtime.go; B-182",
  "【B-182】镜像仍打包 Bash 管理器与 shell 脚本、bash 看门狗；Go 二进制与遗留脚本并存。",
  "镜像体积/双运行时并存；过渡期状态。", "源码核对 B-182; B_REPORT §9.6。",
  PARTIAL, "B_GO B-182; REPORT.md §9.6", "P2", "—", "未复测：镜像内容待构建核对", aids=["A-341"])
R("CONTAINER", "容器入口脚本", "容器入口脚本", "docker/docker-entrypoint.sh:162",
  "容器启动入口：初始化/拉起服务/看门狗。",
  "container up/down/status", "internal/cli/container.go; B-081/082/083",
  "Go 提供容器直连 PID 模式编排；bash 看门狗仍在镜像内（B-182）。", "入口模型过渡期双轨。", "源码核对 B-081…083。",
  PARTIAL, "B_GO B-081/B-082/B-083/B-182", "P2", "—", "未复测：容器入口待容器环境验证", aids=["A-342"])
R("CONTAINER", "fake-systemctl", "fake-systemctl", "docker/fake-systemctl:152",
  "容器内模拟 systemctl 命令。",
  "容器直连 PID 模式", "internal/container/runtime.go; B-129",
  "Go 容器模式直接管理 PID 进程；fake-systemctl 脚本仍随镜像保留。", "模拟层过渡期保留。", "源码核对 B-129。",
  PARTIAL, "B_GO B-129/B-182", "P3", "—", "未复测：容器 systemctl 模拟待容器验证", aids=["A-343"])
R("CONTAINER", "docker-compose 编排", "docker-compose.yml",
  "docker-compose.yml",
  "compose 服务/卷/端口编排。",
  "compose 服务/卷映射", "internal/container/runtime.go",
  "容器部署的服务/卷/端口映射对等保留。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/container", "N/A", "—", "源码核对通过", aids=["A-344"])
R("CONTAINER", "Dockerfile v3.3.7→main 变更", "Dockerfile 版本变更", "docker/Dockerfile",
  "基线镜像/标签从 v3.3.7 切到 main 的演进。",
  "（发布工程演进）", "docker/Dockerfile",
  "属镜像构建基线演进，非宿主产品能力对等项。", "不影响运行时对等。", "源码核对。",
  INTENT, "本轮源码核对 docker/Dockerfile", "P3", "—", "已核对：构建基线记录在案", aids=["A-345"])
R("CONTAINER", "容器文档", "容器文档", "docker/DOCKER.md:117",
  "容器部署/维护说明文档。",
  "（文档随镜像）", "docker/DOCKER.md",
  "文档为配套材料；Go 侧产品能力不依赖该文档条目。", "文档配套项。", "源码核对。",
  INTENT, "本轮源码核对 docker/DOCKER.md", "P3", "—", "已核对：文档配套", aids=["A-346"])

# ============ EXTERNAL_RESOURCE ============
R("EXTERNAL_RESOURCE", "版本清单 API（jsDelivr）", "版本清单 API（jsDelivr）", "install.sh:fetch_versions_json@581",
  "经 jsDelivr 拉版本清单（首选）。",
  "release 渠道清单 fetch", "internal/nginx/versions.go; release",
  "首选渠道清单拉取。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/nginx/versions.go", "N/A", "—", "源码核对通过", aids=["A-347"])
R("EXTERNAL_RESOURCE", "版本清单 API（raw）", "版本清单 API（raw）", "install.sh:fetch_versions_json@581",
  "raw 源作为 jsDelivr 回退。",
  "release 渠道回退", "internal/nginx/versions.go",
  "清单渠道回退。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/nginx/versions.go", "N/A", "—", "源码核对通过", aids=["A-348"])
R("EXTERNAL_RESOURCE", "DNS 解析（DoH）", "DNS 解析（Google DoH）", "install.sh:resolve_domain_ips@6479",
  "经 DoH 解析域名 A/AAAA。",
  "net dns", "internal/cli/net.go:netCommand(dns); B-084",
  "DoH 解析（miekg/dns vendor）。", "无感知退化。", "源码核对 B-084。",
  FULL, "B_GO B-084", "N/A", "—", "源码核对通过", aids=["A-349"])
R("EXTERNAL_RESOURCE", "acme.sh 获取", "acme.sh 获取", "install.sh:ssl_install@7967",
  "下载/准备 acme.sh 脚本（legacy 委托）。",
  "legacy ACME opt-in 引导", "internal/acme; B-181",
  "原生 ACME 为默认；legacy acme.sh 经 IDLELEO_ACME_LEGACY opt-in 委托。", "默认路径不同，legacy 能力保留。", "源码核对 B-181。",
  PARTIAL, "B_GO B-181", "P3", "—", "未复测：legacy 委托路径隔离环境验证", aids=["A-350"])
R("EXTERNAL_RESOURCE", "Nginx 发布包", "Nginx 发布包", "install.sh:nginx_install@7165",
  "下载内置 Nginx 发布包。",
  "nginx 资产下载", "internal/nginx/artifact.go; B-171",
  "发布清单+资产下载、签名校验。", "无感知退化。", "源码核对 B-171。",
  FULL, "B_GO B-171", "N/A", "—", "源码核对通过", aids=["A-351"])
R("EXTERNAL_RESOURCE", "脚本发布包", "脚本发布包", "install.sh:release_sha_contract_required@467",
  "下载脚本发布包并校验 SHA。",
  "管理器二进制发布包", "internal/release/manifest.go; B-188",
  "Go 发布物为管理器二进制；脚本发布包概念映射到二进制发布包。", "发布物形态不同。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/release", "P3", "—", "未复测：发布包字段映射待夹具回归", aids=["A-352"])
R("EXTERNAL_RESOURCE", "Xray 官方安装器", "Xray 官方安装器", "install.sh:xray_installer_url@547",
  "使用官方 install-release.sh 安装 Xray。",
  "xrayartifact 归档渠道", "internal/xrayartifact/artifact.go; B-170",
  "宿主运行时从归档安装；官方安装器仅 Docker 构建使用。", "安装来源模型不同，属架构选择。", "源码核对 B-170。",
  INTENT, "本轮源码核对 internal/xrayartifact, internal/container", "P3", "—", "已核对：归档渠道替代官方安装器", aids=["A-353"])
R("EXTERNAL_RESOURCE", "GeoData 规则源", "GeoData 规则源", "scripts/geo_update.sh",
  "Loyalsoldier v2ray-rules-dat geoip/geosite。",
  "geodata 资产源", "internal/geodata/apply.go; B-173",
  "GeoIP/GeoSite 规则数据源。", "无感知退化。", "源码核对 B-173。",
  FULL, "B_GO B-173", "N/A", "—", "源码核对通过", aids=["A-354"])
R("EXTERNAL_RESOURCE", "桥接资产清单", "桥接资产清单", "install.sh:bridge_install_manifest@14097",
  "桥接资产清单 URL/条目。",
  "bridge prepare 清单", "internal/legacybridge/bridge.go; B-051",
  "prepare 快照/计划清单落盘。", "无感知退化。", "源码核对 B-051。",
  FULL, "B_GO B-051", "N/A", "—", "源码核对通过", aids=["A-355"])
R("EXTERNAL_RESOURCE", "子脚本远程地址", "子脚本远程地址", "install.sh:ensure_sub_script@4747",
  "按远程 URL 拉取子脚本。",
  "（无等价；Go 二进制自包含）", "—",
  "Go 二进制自包含，无远程子脚本拉取机制。", "子脚本远程分发模型不适用。", "源码核对。",
  INTENT, "本轮源码核对：Go 单二进制自包含", "P3", "—", "已核对：无远程子脚本", aids=["A-356"])
R("EXTERNAL_RESOURCE", "文档链接", "文档链接", "install.sh:install_link_image@10367",
  "分享/信息中附带文档链接。",
  "（部分）", "internal/cli/shareinfo.go",
  "分享渲染中附带链接；文档链接集合等价未逐一确认。", "文档链接覆盖部分具备。", "源码核对 shareinfo.go。",
  PARTIAL, "本轮源码核对 internal/cli/shareinfo.go", "P3", "—", "未复测：文档链接集合待链接核对", aids=["A-357"])
R("EXTERNAL_RESOURCE", "本地上游服务名", "本地上游服务名", "install.sh:nginx_upstream_server_set@4811",
  "上游后端本地服务名（xray-ws/grpc/xhttp-server）。",
  "balance add 上游配置", "internal/cli/balance.go",
  "上游后端服务名映射。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-017", "N/A", "—", "源码核对通过", aids=["A-358"])

# ============ DETECTION_VALIDATION ============
R("DETECTION_VALIDATION", "程序存在探测", "程序存在探测", "install.sh:check_program@14778",
  "检查命令/二进制是否在 PATH。",
  "host.Run 探测", "internal/host",
  "命令存在性探测。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/host", "N/A", "—", "源码核对通过", aids=["A-359"])
R("DETECTION_VALIDATION", "本地连接探测(curl)", "本地连接探测(curl)", "install.sh:curl_local_connect@14802",
  "本地 curl 探测端口连通。",
  "clientprobe 本地连接", "internal/clientprobe",
  "本地连通探测。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/clientprobe", "N/A", "—", "源码核对通过", aids=["A-360"])
R("DETECTION_VALIDATION", "本地连接探测(xhttp)", "本地连接探测(xhttp)", "install.sh:curl_local_connect_xhttp@14806",
  "本地 xhttp 探测端口连通。",
  "clientprobe 本地连接", "internal/clientprobe",
  "xhttp 本地探测。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/clientprobe", "N/A", "—", "源码核对通过", aids=["A-361"])
R("DETECTION_VALIDATION", "TCP 本地连接探测", "TCP 本地连接探测", "install.sh:tcp_local_connect@14820",
  "TCP 拨号探测本地端口。",
  "clientprobe TCP 拨号", "internal/clientprobe",
  "TCP 本地拨号探测。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/clientprobe", "N/A", "—", "源码核对通过", aids=["A-362"])
R("DETECTION_VALIDATION", "Xray 入站端口读取", "Xray 入站端口读取", "install.sh:xray_inbound_port@14827",
  "从配置读取入站端口。",
  "xraycfg 配置读取", "internal/xraycfg",
  "入站端口读取。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/xraycfg", "N/A", "—", "源码核对通过", aids=["A-363"])
R("DETECTION_VALIDATION", "Xray 入站监听读取", "Xray 入站监听读取", "install.sh:xray_inbound_listen@14834",
  "从配置读取入站监听地址。",
  "xraycfg 配置读取", "internal/xraycfg",
  "入站监听读取。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/xraycfg", "N/A", "—", "源码核对通过", aids=["A-364"])
R("DETECTION_VALIDATION", "ONLY 监听地址", "ONLY 监听地址", "install.sh:none_mode_listen_address@14842",
  "解析 ONLY 模式后端监听地址。",
  "xraycfg listen 读取", "internal/xraycfg/xraycfg.go:339-349",
  "后端监听地址解析。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/xraycfg/xraycfg.go", "N/A", "—", "源码核对通过", aids=["A-365"])
R("DETECTION_VALIDATION", "传输 TCP 端口校验", "传输 TCP 端口校验", "install.sh:check_transport_tcp_ports@14851",
  "校验各传输入站 TCP 端口可用。",
  "netcfg 端口校验", "internal/netcfg",
  "端口合法性/占用校验。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-366"])
R("DETECTION_VALIDATION", "Reality TCP 端口校验", "Reality TCP 端口校验", "install.sh:check_reality_tcp_ports@14864",
  "校验 Reality 入站 TCP 端口可用。",
  "netcfg 端口校验", "internal/netcfg",
  "Reality 端口校验。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-367"])
R("DETECTION_VALIDATION", "Xray 本地连接检查", "Xray 本地连接检查", "install.sh:check_xray_local_connect@14878",
  "本地检查 Xray 入站连通。",
  "clientprobe", "internal/clientprobe",
  "本地连通检查。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/clientprobe", "N/A", "—", "源码核对通过", aids=["A-368"])
R("DETECTION_VALIDATION", "在线版本连接检查", "在线版本连接检查", "install.sh:check_online_version_connect@14913",
  "检查更新渠道可达性。",
  "release 清单可达性", "internal/release",
  "渠道清单拉取可达性；在线版本连接检查等价粒度未完全确认。", "更新渠道自检部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/release", "P3", "—", "未复测：渠道可达性待隔离网络验证", aids=["A-369"])
R("DETECTION_VALIDATION", "域名校验", "域名校验", "install.sh:domain_check@7998",
  "域名格式 + nmap 探测 TLS1.3/X25519/HTTP2 能力。",
  "xraycfg 域名格式校验", "internal/xraycfg",
  "Go 做域名格式校验；nmap TLS1.3/X25519/H2 探测未移植。", "伪装站点能力探测弱化。", "源码核对：Go 无 nmap 探测。",
  PARTIAL, "本轮源码核对 internal/xraycfg, internal/netcfg", "P2", "—", "未复测：站点能力探测待真实域名验证", aids=["A-370"])
R("DETECTION_VALIDATION", "IP 校验", "IP 校验", "install.sh:ip_check@8199",
  "校验 IPv4/IPv6 格式。",
  "netcfg IP 分类", "internal/netcfg",
  "IP 格式校验。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-371"])
R("DETECTION_VALIDATION", "端口占用检查", "端口占用检查", "install.sh:port_exist_check@8333",
  "检查端口是否被占用。",
  "netcfg 占用检查", "internal/netcfg",
  "端口占用探测。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-372"])
R("DETECTION_VALIDATION", "端口监听信息", "端口监听信息", "install.sh:port_listener_info@8291",
  "读取端口监听进程/地址信息。",
  "（部分）", "internal/netcfg",
  "Go 侧监听信息读取粒度未完全确认。", "监听者信息探查部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/netcfg", "P3", "—", "未复测：监听者信息待真实主机验证", aids=["A-373"])
R("DETECTION_VALIDATION", "项目服务 PID 判断", "项目服务 PID 判断", "install.sh:is_project_service_pid@8302",
  "判断 PID 是否为本项目服务。",
  "container 直连 PID / systemd 状态", "internal/container/runtime.go",
  "PID 归属判断模型不同；等价粒度未完全确认。", "进程归属判断部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/container", "P3", "—", "未复测：PID 归属待真实主机验证", aids=["A-374"])
R("DETECTION_VALIDATION", "Reality 保留端口", "Reality 保留端口", "install.sh:is_reality_reserved_port@3091",
  "判断端口是否为 Reality 保留端口。",
  "netcfg 保留端口", "internal/netcfg",
  "保留端口判定。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-375"])
R("DETECTION_VALIDATION", "Reality 保留端口批量校验", "Reality 保留端口批量校验", "install.sh:validate_reality_reserved_ports@3109",
  "批量校验端口集合是否保留/合法。",
  "netcfg 批量校验", "internal/netcfg",
  "批量端口校验。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-376"])
R("DETECTION_VALIDATION", "端口号合法性", "端口号合法性", "install.sh:validate_port_number@3118",
  "校验端口号 1-65535。",
  "netcfg 端口号校验", "internal/netcfg; xraycfg.go:517-530",
  "端口号 1-65535 校验。", "无感知退化。", "源码核对 + 本轮实测。",
  FULL, "本轮源码核对 internal/xraycfg/xraycfg.go:517-530", "N/A", "—", "源码/实测核对通过", aids=["A-377"])
R("DETECTION_VALIDATION", "活动端口校验", "活动端口校验", "install.sh:validate_active_ports@3123",
  "校验活动监听端口集合。",
  "netcfg 活动端口", "internal/netcfg",
  "活动端口校验。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-378"])
R("DETECTION_VALIDATION", "端口设置", "端口设置", "install.sh:port_set@3160",
  "设置/回退端口值。",
  "change set-inbound-port", "internal/cli/change.go; B-007",
  "端口设置。", "无感知退化。", "源码核对 B-007。",
  FULL, "B_GO B-007", "N/A", "—", "源码核对通过", aids=["A-379"])
R("DETECTION_VALIDATION", "随机端口生成", "随机端口生成", "install.sh:generate_random_port@2309",
  "生成随机可用端口。",
  "netcfg 随机端口", "internal/netcfg",
  "随机可用端口生成。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-380"])
R("DETECTION_VALIDATION", "域名 IP 解析", "域名 IP 解析", "install.sh:resolve_domain_ips@6479",
  "解析域名 A/AAAA。",
  "net dns", "internal/cli/net.go; B-084",
  "DoH 解析。", "无感知退化。", "源码核对 B-084。",
  FULL, "B_GO B-084", "N/A", "—", "源码核对通过", aids=["A-381"])
R("DETECTION_VALIDATION", "IP 列表重叠校验", "IP 列表重叠校验", "install.sh:ip_lists_overlap@6526",
  "校验两组 IP/CIDR 是否重叠。",
  "（部分）", "internal/netcfg",
  "Go 侧 IP 重叠判定等价未完全确认。", "网段重叠校验部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/netcfg", "P3", "—", "未复测：CIDR 重叠待夹具回归", aids=["A-382"])
R("DETECTION_VALIDATION", "域名网络记录校验", "域名网络记录校验", "install.sh:validate_domain_network_records@6546",
  "校验域名 A/AAAA 记录与当前配置匹配。",
  "（部分）", "internal/netcfg",
  "Go 记录校验等价未完全确认。", "记录一致性校验部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/netcfg", "P3", "—", "未复测：记录校验待真实域名验证", aids=["A-383"])
R("DETECTION_VALIDATION", "公网网络能力探测", "公网网络能力探测", "install.sh:detect_public_network_capabilities@2243",
  "探测公网入站/出网能力。",
  "（部分）", "internal/netcfg",
  "Go 公网能力探测等价未完全确认。", "公网能力自检部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/netcfg", "P3", "—", "未复测：公网能力探测待隔离网络验证", aids=["A-384"])
R("DETECTION_VALIDATION", "解析 IP 分类", "解析 IP 分类", "install.sh:classify_resolved_ips@2258",
  "分类公网/内网/链路本地/回环 IP。",
  "netcfg IP 分类", "internal/netcfg",
  "IP 分类。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/netcfg", "N/A", "—", "源码核对通过", aids=["A-385"])
R("DETECTION_VALIDATION", "配置推断网络模式", "配置推断网络模式", "install.sh:infer_network_mode_from_config@2273",
  "由配置推断网络模式（公网/内网/回环）。",
  "（部分）", "internal/netcfg",
  "Go 模式推断等价未完全确认。", "模式推断部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/netcfg", "P3", "—", "未复测：模式推断待夹具回归", aids=["A-386"])
R("DETECTION_VALIDATION", "网络运行态确保", "网络运行态确保", "install.sh:ensure_network_runtime_state@2303",
  "确保网络/监听运行态一致。",
  "（部分）", "internal/netcfg",
  "Go 运行态确保等价未完全确认。", "网络运行态自检部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/netcfg", "P3", "—", "未复测：运行态确保待真实主机验证", aids=["A-387"])
R("DETECTION_VALIDATION", "公网 IP 获取", "公网 IP 获取", "install.sh:get_public_ip@2173",
  "探测本机公网出口 IP 用于分享链接。",
  "localip 本地链路地址", "internal/nginx/localip.go:16-43; internal/deploy/deploy.go:372-387,1941-1966",
  "【OWN-01】isLocalIPv4 仅排除回环/未指定地址，未排除链路本地/私有内网；publicShareHost 在 Reality/None 场景回退 LocalIP。Bash get_public_ip 探测公网出口 IP。",
  "NAT/云主机下分享链接 host 可能写成内网/链路本地地址，客户端不可达。", "本轮源码核对 localip.go:16-43, deploy.go publicShareHost。",
  PARTIAL, "OWNER-NOTES.md OWN-01; 本轮源码核对 internal/nginx/localip.go:16-43, internal/deploy/deploy.go:1941-1966", "P1", "—",
  "未复测：公网出口探测待真实云主机/双栈环境验证", aids=["A-388"])
R("DETECTION_VALIDATION", "系统检查", "系统检查", "install.sh:check_system@2512",
  "检查系统版本/架构/内核。",
  "deploy 系统/架构检查", "internal/deploy",
  "系统/架构校验；Go 管理器不运行系统包管理器，依赖预装。", "系统检查部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/deploy", "P2", "—", "未复测：系统兼容矩阵待多系统验证", aids=["A-389"])
R("DETECTION_VALIDATION", "受支持系统校验", "受支持系统校验", "install.sh:validate_supported_system@2461",
  "校验系统在支持清单内。",
  "deploy 支持清单", "internal/deploy",
  "支持系统校验等价未完全确认。", "支持清单校验部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/deploy", "P3", "—", "未复测：支持清单待多系统验证", aids=["A-390"])
R("DETECTION_VALIDATION", "依赖安装", "依赖安装", "install.sh:dependency_install@2979",
  "安装缺失依赖（包管理器）。",
  "（无等价；Go 不跑包管理器）", "—",
  "Go 管理器不执行 apt/yum 等系统包安装；依赖需预装。", "缺依赖时无法自助安装。", "源码核对 B-172。",
  MISSING, "B_GO B-172; B_REPORT §6", "P2", "—", "未复测：依赖预装要求待部署文档确认", aids=["A-391"])
R("DETECTION_VALIDATION", "包安装助手", "包安装助手", "install.sh:pkg_install@2934",
  "封装包管理器安装助手（apt/yum/apk）。",
  "（无等价）", "—",
  "Go 不提供系统包安装助手。", "包安装能力缺失。", "源码核对。",
  MISSING, "本轮源码核对 internal：无包管理器封装", "P3", "—", "未复测：包安装助手缺失待确认", aids=["A-392"])
R("DETECTION_VALIDATION", "基础优化", "基础优化", "install.sh:basic_optimization@3059",
  "文件句柄/内核参数等基础优化。",
  "tcpcfg BBR/fq", "internal/tcpcfg/tcpcfg.go; B-089",
  "BBR/fq 队列调度由 tcpcfg 覆盖；文件句柄等其他 sysctl 基础优化等价未确认。", "基础优化部分具备。", "源码核对 tcpcfg。",
  PARTIAL, "本轮源码核对 internal/tcpcfg", "P2", "—", "未复测：其余 sysctl 优化待真实主机验证", aids=["A-393"])

# ============ I18N_ENV ============
R("I18N_ENV", "语言初始化", "语言初始化", "install.sh:init_language@2726",
  "初始化语言目录/默认语言。",
  "language 初始化", "internal/cli/language.go; B-152",
  "语言偏好初始化。", "无感知退化。", "源码核对 B-152。",
  FULL, "B_GO B-152", "N/A", "—", "源码核对通过", aids=["A-394"])
R("I18N_ENV", "语言设置", "语言设置", "install.sh:set_language@14929",
  "设置并即时切换界面语言。",
  "language / --lang", "internal/cli/language.go; B-152",
  "语言切换落 language.conf。", "无感知退化。", "源码核对 B-152。",
  FULL, "B_GO B-152", "N/A", "—", "源码核对通过", aids=["A-395"])
R("I18N_ENV", "i18n 目录源", "i18n 目录源", "install.sh:_xray_i18n_source_catalog@101",
  "消息目录来源（内编/外部）。",
  "内建 user_messages.json", "internal/i18n; B-152",
  "消息目录内建。", "无感知退化。", "源码核对 B-152。",
  FULL, "B_GO B-152", "N/A", "—", "源码核对通过", aids=["A-396"])
R("I18N_ENV", "i18n 回退英文", "i18n 回退英文", "install.sh:_xray_i18n_fallback_en@232",
  "缺译文时回退英文。",
  "i18n 英文回退", "internal/i18n",
  "缺译文回退英文。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/i18n", "N/A", "—", "源码核对通过", aids=["A-397"])

# ============ HIDDEN_INTERNAL ============
R("HIDDEN_INTERNAL", "文件完整性校验", "文件完整性校验", "install.sh:check_file_integrity@14362",
  "校验脚本/产物文件摘要完整。",
  "artifact sha256 校验", "internal/xrayartifact; internal/nginx",
  "下载产物 sha256/签名校验；脚本自身完整性自检等价未完全确认。", "完整性校验部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/xrayartifact, internal/nginx", "P3", "—", "未复测：脚本自检待夹具回归", aids=["A-398"])
R("HIDDEN_INTERNAL", "版本读取", "版本读取", "install.sh:read_version@14387",
  "读取当前管理器版本。",
  "idleleo --version", "cmd/idleleo/main.go:17; cli.go",
  "版本读取入口。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 cmd/idleleo/main.go", "N/A", "—", "源码核对通过", aids=["A-399"])
R("HIDDEN_INTERNAL", "维护入口", "维护入口", "install.sh:maintain@14464",
  "内部维护命令入口（未公开）。",
  "（无等价公开入口）", "—",
  "Go 无对应内部维护入口；维护能力经 doctor/repair。", "内部维护命令缺失。", "源码核对。",
  MISSING, "本轮源码核对 internal/cli", "P3", "—", "未复测：维护入口需求待确认", aids=["A-400"])
R("HIDDEN_INTERNAL", "子脚本确保下载", "子脚本确保下载", "install.sh:ensure_sub_script@4747",
  "确保子脚本已下载并就位。",
  "（无等价；Go 自包含）", "—",
  "Go 单二进制自包含，无子脚本下载。", "子脚本机制不适用。", "源码核对。",
  INTENT, "本轮源码核对：Go 自包含", "P3", "—", "已核对：无子脚本机制", aids=["A-401"])
R("HIDDEN_INTERNAL", "下载文件", "下载文件", "install.sh:download_file@1962",
  "通用文件下载（带校验/缓存）。",
  "artifact 下载", "internal/xrayartifact; internal/nginx",
  "通用下载与缓存就位。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/xrayartifact, internal/nginx", "N/A", "—", "源码核对通过", aids=["A-402"])
R("HIDDEN_INTERNAL", "下载脚本文件", "下载脚本文件", "install.sh:download_script_file@1984",
  "下载可执行脚本文件。",
  "（无等价）", "—",
  "Go 无脚本下载场景（自包含）。", "脚本下载机制不适用。", "源码核对。",
  INTENT, "本轮源码核对：Go 自包含", "P3", "—", "已核对：无脚本下载", aids=["A-403"])
R("HIDDEN_INTERNAL", "发布清单路径", "发布清单路径", "install.sh:release_manifest_path@2022",
  "解析发布清单路径。",
  "release manifest 路径守卫", "internal/release/manifest.go",
  "清单路径解析与守卫。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/release/manifest.go", "N/A", "—", "源码核对通过", aids=["A-404"])
R("HIDDEN_INTERNAL", "子脚本 SHA256", "子脚本 SHA256", "install.sh:helper_script_sha256@2041",
  "校验子脚本 SHA256。",
  "artifact sha256 校验", "internal/release/signature.go",
  "下载产物摘要校验；逐子脚本哈希校验等价未完全确认。", "摘要校验部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/release/signature.go", "P3", "—", "未复测：逐脚本哈希待夹具回归", aids=["A-405"])
R("HIDDEN_INTERNAL", "JSON 下载", "JSON 下载", "install.sh:download_json_file@2058",
  "下载 JSON 清单/配置。",
  "release 清单 fetch", "internal/release",
  "JSON 清单下载解析。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/release", "N/A", "—", "源码核对通过", aids=["A-406"])
R("HIDDEN_INTERNAL", "stats 脚本确保", "stats 脚本确保", "install.sh:xray_stats_script_ensure@2093",
  "确保 stats 辅助脚本就位。",
  "（无等价；stats 内建）", "—",
  "Go stats 采集内建，无辅助脚本就位机制。", "脚本机制不适用。", "源码核对。",
  INTENT, "本轮源码核对 internal/cli/stats.go", "P3", "—", "已核对：stats 内建", aids=["A-407"])
R("HIDDEN_INTERNAL", "Xray 安装发布", "Xray 安装发布", "install.sh:xray_install_release@2143",
  "Xray 发布产物安装。",
  "xrayartifact 归档安装", "internal/xrayartifact/artifact.go; B-170",
  "归档渠道安装；官方安装器路径不保留（见 A-353）。", "安装渠道模型不同。", "源码核对 B-170。",
  PARTIAL, "B_GO B-170", "P3", "—", "未复测：归档安装流程待隔离环境验证", aids=["A-408"])
R("HIDDEN_INTERNAL", "内部桥接提议", "内部桥接提议", "install.sh:bridge_migration_offer@14211",
  "桥接迁移内部提议入口。",
  "bridge audit/prepare", "internal/cli/bridge.go; B-049/B-051",
  "桥接审计/准备。", "无感知退化。", "源码核对。",
  FULL, "B_GO B-049/B-051", "N/A", "—", "源码核对通过", aids=["A-409"])
R("HIDDEN_INTERNAL", "内部 GeoData 迁移", "内部 GeoData 迁移", "install.sh:geodata_migrate_legacy@6134",
  "旧版 GeoData 内部迁移。",
  "MigrateLegacyDir", "internal/geodata/apply.go:216",
  "旧布局迁移。", "无感知退化。", "源码核对。",
  FULL, "本轮源码核对 internal/geodata/apply.go:216", "N/A", "—", "源码核对通过", aids=["A-410"])
R("HIDDEN_INTERNAL", "Shell 版本配置同步", "Shell 版本配置同步", "install.sh:sync_shell_version_config_with_actual@14345",
  "同步脚本版本与实际安装版本配置。",
  "metadata 安装片段版本", "internal/store/metadata.go",
  "Go metadata 记录安装版本；脚本版本↔实际版本同步等价未完全确认。", "版本同步部分具备。", "源码核对。",
  PARTIAL, "本轮源码核对 internal/store/metadata.go", "P3", "—", "未复测：版本同步待夹具回归", aids=["A-411"])

# ============ BUILD_RELEASE_VERIFY（CI/发布工具链，非宿主运行时） ============
CI_NOTE = "CI/发布验证工具链，不在宿主产品运行时；Go 发布由 packaging/build-go-release.sh 与 workflow 承接。"
for aid, name, src in [
    ("A-412", "sign_json_ed25519.sh", "scripts/sign_json_ed25519.sh:37"),
    ("A-413", "preflight_manifest_signature.sh", "scripts/preflight_manifest_signature.sh:68"),
    ("A-414", "preflight_versions_signature.sh", "scripts/preflight_versions_signature.sh:118"),
    ("A-415", "checkout_external_repo.sh", "scripts/checkout_external_repo.sh:50"),
    ("A-416", "merge_checked_pr.sh", "scripts/merge_checked_pr.sh:47"),
    ("A-417", "check_shell_release_intent.py", "scripts/check_shell_release_intent.py:37"),
    ("A-418", "cleanup_workflow_runs.py", "scripts/cleanup_workflow_runs.py:209"),
    ("A-419", "generate_rill_host_contract.py", "scripts/generate_rill_host_contract.py:84"),
    ("A-420", "native_payload_check.py", "scripts/native_payload_check.py:337"),
    ("A-421", "release_automation.py", "scripts/release_automation.py:629"),
    ("A-422", "verify_rill_host_contract.py", "scripts/verify_rill_host_contract.py:117"),
    ("A-423", "verify_p1_nginx_native.sh", "scripts/verify_p1_nginx_native.sh:152"),
    ("A-424", "verify_p1_virtual_env.sh", "scripts/verify_p1_virtual_env.sh:53"),
    ("A-425", "verify_unverified_local.sh", "scripts/verify_unverified_local.sh:926"),
    ("A-426", "arm64_user_checks.sh", "scripts/ci/arm64_user_checks.sh:80"),
    ("A-427", "arm64_vm_checks.sh", "scripts/ci/arm64_vm_checks.sh:158"),
    ("A-428", "bbr_checks.sh", "scripts/ci/bbr_checks.sh:111"),
    ("A-429", "build_nginx_cache.sh", "scripts/ci/build_nginx_cache.sh:63"),
    ("A-430", "docker_checks.sh", "scripts/ci/docker_checks.sh:336"),
    ("A-431", "fail2ban_checks.sh", "scripts/ci/fail2ban_checks.sh:184"),
    ("A-432", "firewall_checks.sh", "scripts/ci/firewall_checks.sh:149"),
    ("A-433", "relay_checks.sh", "scripts/ci/relay_checks.sh:220"),
    ("A-434", "systemd_container_checks.sh", "scripts/ci/systemd_container_checks.sh:135"),
]:
    R("BUILD_RELEASE_VERIFY", name, name, src,
      "发布/CI 签名、对账、契约生成与回归检查脚本。",
      "Go 发布构建/工作流", "packaging/build-go-release.sh; .github/workflows",
      CI_NOTE, "非宿主运行时能力，不参与主机对等判定。", "源码/仓库结构核对。",
      INTENT, "本轮源码核对 packaging/, .github/workflows/", "P3", "—",
      "已核对：CI 工具链不在宿主运行时", aids=[aid])

# ============ Go 独有能力（G-01…） ============
def G(cat, name, g_entry, g_src, g_diff, impact, verify, result, evidence, sev, aids=None):
    R(cat, name, "（Bash 无对应）", "—", "—", g_entry, g_src, g_diff, impact, verify,
      result, evidence, sev, "—", "源码核对通过", baseline="B", go_only="是", aids=aids)

G("CLI_TOOLING", "独立恢复二进制 idleleo-recover", "idleleo-recover",
  "cmd/idleleo-recover; B-002",
  "独立可执行恢复二进制，事务中断收敛。", "故障恢复场景更直接。", "源码核对 B-002。",
  BETTER, "B_GO B-002", "N/A")
G("CLI_TOOLING", "parity-adapter L0 校准二进制", "parity-adapter",
  "cmd/parity-adapter; B-003",
  "L0 环境校准/适配辅助（测试 harness）。", "测试/校准工具，Bash 无对应。", "源码核对 B-003。",
  BETTER, "B_GO B-003", "N/A")
G("DIAGNOSTICS", "纯 Go 只读测速", "xray speedtest",
  "internal/cli; B-175",
  "纯 Go 只读带宽/链路测速，不依赖外部测速脚本。", "无外部测速依赖。", "源码核对 B-175。",
  BETTER, "B_GO B-175", "N/A")
G("CLI_TOOLING", "ops 汇总命令", "ops summary",
  "internal/cli/ops.go; B-050",
  "合并运维状态/失败记录/摘要的汇总视图。", "运维一览更集中。", "源码核对 B-050。",
  BETTER, "B_GO B-050", "N/A")
G("DIAGNOSTICS", "专用诊断与修复命令", "doctor / repair",
  "internal/cli/doctor.go; B-106/B-107",
  "独立 doctor 诊断与 repair 修复命令，收敛既有问题。", "诊断/修复入口明确。", "源码核对 B-106/B-107。",
  BETTER, "B_GO B-106/B-107", "N/A")
G("UPDATE_ROLLBACK", "按组件持久化失败记录与重试提示", "（组件失败记录）",
  "internal/componentupdate/failures.go; B-147",
  "按组件持久化最近失败原因/尝试次数/重试提示；Bash 为单条 update_failed.json。", "失败可追溯性更强。", "源码核对 B-147。",
  BETTER, "B_GO B-147", "N/A")
G("CERT_ACME", "原生 ACME 客户端（DNS-01/EAB/账户状态）", "原生 ACME",
  "internal/acme/acme.go; B-177",
  "HTTP-01、DNS-01（exec/rfc2136）、EAB、账户密钥与状态管理；Bash 依赖 acme.sh。", "原生证书能力更强。", "源码核对 B-177。",
  BETTER, "B_GO B-177", "N/A")
G("CONFIG_FIELD", "Identity 绑定存储", "identity.json",
  "internal/xraycfg/identity.go; B-141",
  "按 UUID 持久化 Reality 绑定（shortId/spiderX/路径/角色）。", "多用户绑定一致性更强。", "源码核对 B-141。",
  BETTER, "B_GO B-141", "N/A")
G("BACKUP_RESTORE_REINSTALL", "事务 journal（phase01 中断恢复）", "事务 journal",
  "internal/host; B-151",
  "有界事务 journal 记录 phase01，硬杀后可收敛。", "中断恢复更可靠。", "源码核对 B-151。",
  BETTER, "B_GO B-151", "N/A")
G("SERVICE_LIFECYCLE", "API 服务控制", "xray api status/enable",
  "internal/cli/xray.go; B-042/B-043",
  "Xray API 服务状态/开关命令。", "API 服务可独立控制。", "源码核对 B-042/B-043。",
  BETTER, "B_GO B-042/B-043", "N/A")
G("GO_BRIDGE", "元数据导入/导出", "metadata import/export",
  "internal/cli/bridge.go; B-058/B-059",
  "单源元数据合同导入/导出，桥接可审计。", "元数据可交换性更强。", "源码核对 B-058/B-059。",
  BETTER, "B_GO B-058/B-059", "N/A")
G("DIAGNOSTICS", "net dns 专用诊断命令", "net dns",
  "internal/cli/net.go; B-084",
  "独立 DNS 解析诊断命令。", "网络诊断入口明确。", "源码核对 B-084。",
  BETTER, "B_GO B-084", "N/A")
G("BACKUP_RESTORE_REINSTALL", "备份完整性校验", "backup verify",
  "internal/cli/backup.go; B-109",
  "只读校验归档完整性/清单。", "备份可信度更高。", "源码核对 B-109。",
  BETTER, "B_GO B-109", "N/A")
G("SCHEDULE", "持久化告警记录", "schedule alert",
  "internal/schedule/alert.go; B-064/B-146",
  "持久化告警记录与 Webhook 投递。", "告警可追溯。", "源码核对 B-064/B-146。",
  BETTER, "B_GO B-064/B-146", "N/A")
G("CONFIG_FIELD", "受管 Nginx 文件检视", "xray nginx-files",
  "internal/cli/nginxfiles.go; B-029",
  "检视受管 Nginx 配置/证书文件清单。", "配置可见性更强。", "源码核对 B-029。",
  BETTER, "B_GO B-029", "N/A")
