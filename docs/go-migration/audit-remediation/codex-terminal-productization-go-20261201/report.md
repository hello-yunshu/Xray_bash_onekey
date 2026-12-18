# Round160 增量：四个缺陷修复 + 中断恢复 + BBR

完整报告见 [report-cloud-round160-20261218.md](report-cloud-round160-20261218.md)，证据索引见 [evidence/round160-20261218/](evidence/round160-20261218/)。产品代码改为 `9c302ca7a`；主机仍为 `EMULATED_SYSTEMD_HOST`。

- **缺陷 1**：`xray api enable` 后 `config edit --public-port` 报 `unsupported inbound network combination [ws raw]`。根因是 api 的 `dokodemo-door` inbound 被计入 transport，且再生成会丢弃 api/stats/policy 与 api 路由规则。修复后 VM 上 apply rc=0、Nginx 8443、`drift=[]`，api/policy/`finalRules` 保留。
- **缺陷 2**：`--keep-config` 重装把公网端口重置为 443。根因是 TLS 公网端口未设置时固定回落 443，`--port` 只写 `Port`。修复后无 `--port` 时端口与配置 SHA 不变，`--port 9443` 正确迁移，再还原 8443。
- **缺陷 3**：Xray 26.11 Freedom 默认阻断私网目标。生成器保持与 Bash 逐字节一致，安装写入运行配置时补 `finalRules: [{"action":"allow"}]`（编辑保留既有 settings）；产品默认配置下真实客户端访问 `10.0.2.2:19000` 成功。
- **缺陷 4**：`stats` 零计数打印 `<nil>`，现为 `0`。
- **补充**：`change set-inbound-port` 被 SIGKILL 后 journal `PREPARED`，`change recover` 收敛为 `rolled-back`；4 KiB tmpfs 上 `backup create` rc=1 且无残留；BBR 在模块缺失时拒绝 apply，`modprobe tcp_bbr` 后 apply/rollback 与冷启动持久化均通过。
- **门禁**：`go build ./...`、`go test ./internal/...`、颜色 101/0、hygiene 0、Go user-message 扫描通过。
- **仍 BLOCKED/NOT_RUN**：签名更新（无生产私钥）、secondary/relay、公共 ACME/DNS、owner 视觉接受与 OPS 重签。

# Round159 增量：VM 内业务闭环（事务信号 / 服务生命周期 / 数据面 / 升级）

完整报告见 [report-cloud-round159-20261218.md](report-cloud-round159-20261218.md)，证据索引见 [evidence/round159-20261218/](evidence/round159-20261218/)。产品代码**未修改**；主机为重建的 TCG Debian 13（镜像 SHA512 与官方一致，`pid1=systemd`，`EMULATED_SYSTEMD_HOST`），不是真实 VPS。

- **P1-A 事务阶段信号**：`change set-inbound-port` 与 `xray user add` 在配置已写入、服务重启中注入 SIGINT/Ctrl-C（zh/en，PTY 为真 `\x03`），**4/4 `ROLLED_BACK`**，rc=9，`serviceExit=-1`，readBack 的配置 SHA/端口/用户数与注入前一致，`xray -test` = OK，服务保持 active。首轮 PTY 采集顺序错误导致的 COMMITTED 原文保留并标注为无效信号例。
- **服务生命周期**：真实 systemd 下 stop/start/restart 均 rc=0 且 MainPID 变化；`service reload` 被 systemd 真实拒绝（rc=1）；`ExecStartPre=/bin/false` 注入后 `status` 如实显示 `activating/failed`，产品未误报成功；失败循环触发 `Start request repeated too quickly`，需 `systemctl reset-failed`。`xray logs rotate enable` 在未装 logrotate 时明确拒绝且零写入，装上后 `logrotate -d` 真实 dry-run 覆盖 xray 与 nginx 两组日志。
- **数据面**：产品 `xray config edit --public-port 8443` 后 Nginx 443→8443，真实 VLESS 客户端（`pinnedPeerCertSha256`）建立会话；经隧道 origin 请求成功，服务端 access log 记录 `[VLESS-ws-in -> direct] email: me@hey.run`；隧道公网出口 IP `203.0.113.10`，宿主代理对照 `203.0.113.12`；旧端口 reset、停服后失败、起服后恢复。Xray 26.11.9 Freedom 默认阻断私网目标，测试用 `finalRules` allow 仅为取证，随后恢复原始字节。
- **安装/升级**：引擎 `26.10.31 → 26.11.9` 升级 `--keep-config` 保留配置 SHA 与用户；**Bash 遗留安装 → `bridge` 迁移 BLOCKED**：遗留安装器需要直连 GitHub/域名 TLS，本沙箱只有 HTTP 代理，Xray 下载失败并中止于 GeoData 布局。对 Go 根 `bridge audit` 得 `blocked/legacy-metadata-missing`。
- **缺口项**：`service status`/`update status` 六语恒为同一机器契约（未本地化，已登记为契约说明，未改产品）；`stats` 真实计数 `uplink=333 downlink=702`（3 次隧道请求），重启后 `<nil>`，被阻断请求仍计 uplink=226。
- **新发现（未改产品）**：`xray api enable` 后 `xray config edit --public-port` 失败 `unsupported inbound network combination [ws raw]`（api inbound 的 `streamSettings:null` 被当作 raw）；`--keep-config` 重装把公网端口重置为 443 且 `metadata.install.port=443`。
- 正向签名更新仍 **BLOCKED**（无生产私钥）；公共 ACME、BBR、SIGKILL/ENOSPC 中断恢复、secondary/relay、18 屏 owner 接受仍 NOT_RUN。状态不变：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**。

---

# Round158 增量：沙箱余项（用户信号 / 非交互 / 五类命令六语 / D2 对照）

本轮不改变历史结论与账本分母，完整报告见 [report-cloud-round158-20261218.md](report-cloud-round158-20261218.md)，D2 对照与影响分析见 [d2-task-parity-round158-20261218.md](d2-task-parity-round158-20261218.md)。产品代码**未修改**（`git diff --stat 8c36c7794..HEAD -- internal cmd` 为空）。

- **P1-A 用户流程信号**：add-user 输入页/确认页/高级 UUID 页、remove-user 对象选择页/确认页，zh/en × SIGINT/Ctrl-C/EOF/`0`，共 **40/40 PASS**；每例先等本地化 marker 上屏再注入，rc 精确（130/0），无 `COMMITTED`，root 前后快照逐文件一致、`changedPaths=[]`。证据 [p1a-user-signal-matrix.json](evidence/round158-20261218/p1a-user-signal-matrix.json)。
- **非交互矩阵**：`/dev/null`、pipe、stdin/stdout redirect、`doctor --json`（含"stdin 空但保持打开"证明不等待输入）、`stats --json`，六语 × 六形态 **36/36 PASS**；无菜单、无 ANSI、JSON 纯 stdout、stdout/stderr 分离。证据 [p2-noninteractive-matrix.json](evidence/round158-20261218/p2-noninteractive-matrix.json)。
- **五类命令六语人类输出**：doctor / service / update / stats / logs 共 **36/36 PASS**。其中 `doctor`、`stats`、`logs` 失败路径确为本地化；`service status` 是英文 Go 常量且对沙箱根显式拒绝（rc 2），`update status` 是稳定 `key=value` 机器契约——两者**未本地化**，作为已记录缺口保留，未改产品。证据 [p3-human-output-six-language.json](evidence/round158-20261218/p3-human-output-six-language.json)。
- **D2**：七类任务分类表 + Git impact map 已交付；Round149 证据因产品树与 `8c36c7794` 完全一致而可复用，Round147 因 `df8db2579..HEAD` 改动 `menu.go`/`catalog.json` 标为 `NOT_RERUN`。D2 整体仍 **OPEN**。
- 未关闭：真实 systemd 服务控制与 `service`/`update` 本地化、`stats` 真实计数、端口完整客户端成功页、可信正向签名更新、迁移/secondary、公共 ACME、BBR、中断恢复、Round147 360 重拍、外部终端与 owner 视觉签收。
- 状态不变：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**；未合并 main、未打 tag、未发布、未接触生产 VPS。
- 真实 CI（提交 `4fb5c6b8`）：8/8 workflow success；Test Install 23 success / 1 skipped / 0 failure 且 `release-gate PASS`；`security-regression` 颜色断言 `found 0`、`Result: 101 passed, 0 failed`。

---

# Round156 增量：云端交付收口索引（Round149–156）

本节只做交付索引，不改变任何历史结论或账本分母。Rounds 149–156 的完整报告分别为 [149](report-cloud-round149-20261217.md)、[150](report-cloud-round150-20261217.md)、[151](report-cloud-round151-20261217.md)、[152](report-cloud-round152-20261218.md)、[153](report-cloud-round153-20261218.md)、[154](report-cloud-round154-20261218.md)、[155](report-cloud-round155-20261218.md)、[156](report-cloud-round156-20261218.md)。

- **P0-A**：3834a40bd 的 3 处 literal ANSI 以 `chr(27)`/`bytes([27])` 窄修复，扫描器未放宽；后续 `f179c993f`、`8c36c7794`、`605c271a7`、`ee9c2bb38`、`c77e05beb`、`de7ebd4fe`、`a9a953306` 均为 30 success / 2 skipped / 0 failure；`11d889578`、`0fac0999d`、`2820a6597` 因并发取消记 INCONCLUSIVE。
- **P0-B**：Round155 在 TCG 模拟主机（`EMULATED_SYSTEMD_HOST`，pid1=systemd）完成真实 TLS+WS 安装（`mode=tls`、`transport=ws`、`nginxVerified=true`），六语 80×24 首页实拍显示 `证书 1 天 / Cert 1 day / Cert. 1 j / گواهی 1 روز / Серт. 1 дн. / 인증서 1일`。自签证书、无客户端数据面，不构成真实 VPS 或 owner 验收。
- **P1-A**：Round149 的 14 PTY + 4 非交互取消/信号负例与 18/18 重放保持有效；端口与备份恢复的输入/预览阶段信号仍 **NOT_RUN**。
- **P1-B**：Round150 沙箱真实用户/端口/备份恢复往返 PASS；Round151 证书状态与日志读取只读 PASS；Round152 篡改/缺失归档拒绝 PASS；Round156 证书所有权预览 `dry-run` 显示 `removed=0 kept=2`、`ownership is not proven` 且文件哈希不变。安装/迁移、服务生命周期、更新、公共 CA 仍 NOT_RUN。
- **P1-C**：语言偏好 14/14；默认只读动态输出 108/108；只读扩展 30/30；拒绝路径 18/18。健康节点与写操作/事务阶段的人类输出仍未系统采集；在线翻译动作已 `CANCELLED_BY_OWNER`，不再是门禁。
- **P2**：34 OPS 只读一致性核对保持 32 DUAL + OPS-14/27 APPROVED_DIFF，未重签；18 屏 owner 终审、原生终端、ACME/BBR/中断恢复/secondary/客户端数据面仍缺真实资源。
- 状态不变：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**；未合并 main、未打 tag、未发布、未接触生产 VPS。

---

# Round147 增量：六语×尺寸显示矩阵与真实恢复失败回滚

本轮产品代码仍为 **`df8db2579`**，没有修改菜单业务逻辑、CLI/JSON schema、事务、权限或回滚实现。新增的 `internal/cli/menu_locale_audit_test.go` 是默认 skip 的 opt-in 显示矩阵导出测试；r147a 重新构建的 `idleleo` SHA-256 仍为 **`6a683bd7aee8da5421c86c5ce4a06fcb391a0177b651d521997074a8034be9c4`**，与 Round147 真实 PTY 候选完全一致。

**D1 六语显示覆盖。** 在一次性双用户 TLS+WS 节点完成 **252/252 个真实 PTY 导航组合**：6 语（zh/en/fr/fa/ru/ko）× 6 尺寸（40/80/120 列 × 24/40 行）× 7 页面（home、language、users、selected、add-user、remove-preview、cancel）。驱动失败 0，耗时 433.3 秒。添加和删除均停在输入或确认前，cancel 在用户名提示输入 `0`；配置 SHA 前后均为 `f96d99be…fcd`，证明这些采集没有业务写入。另导出 **108/108 个 typed-state 结果页**：6 语 × 6 尺寸 × ok/partial/rolled-back，共 108 页、无分页遗漏。结果页明确标记为 **显示夹具，不是事务、探测或回滚证据**。合计 **360 个显示组合**，最终清屏帧的行宽、空网格、裸 `menu.*` 键和返回项检查为 **nav 252/252、result 108/108，bad=0**。原始 PTY、屏幕字节、记录和校验 JSON 在 [Round147 证据目录](evidence/round147-20261217/)，账本见 [menu-coverage-round147.json](menu-coverage-round147.json)。

辅助 pyte 网格曾报告 48 项超宽；复核确认是宽字符填充/拆行伪影，不作为产品缺陷，也不与最终清屏帧的 0 bad 混用。失败的 `vt-validation.json` 原样保留并标记为不用于门禁。本轮仍未覆盖每个真实业务操作 × 六语 × 尺寸、原生波斯语 shaping/bidi、Windows Terminal/ConPTY、手机 SSH、物理终端或 owner 视觉签收；结构通过和少量重建 PNG 都不等于这些结论。

**真实恢复失败与自动回滚。** 在同一 disposable 节点先保留恢复前配置和临时用户，再注入一次性 Xray `ExecStartPre` 失败并执行真实 `backup restore --container --json`。命令 **rc=1**，stderr 保留 `systemctl restart xray` 失败；`restore.json` 为 **`ROLLED_BACK`**。逐项比较全部 **10 个恢复目标**，当前 SHA-256 均等于 journal 的 `oldSha256`，无 mismatch；Xray 配置回到 **`adf1be4c…e7c2`**，恢复前临时用户仍在。pre-restore 归档可读，含 10 个受管文件和 1 个 manifest；当前事务快照目录已删除，`restore-*` 目录残留为 0。清理故障注入后，Xray/Nginx active，真实客户端经 Nginx/Xray 请求 `http://example.com/` 得到 **HTTP/1.1 200 OK / 589 bytes**，doctor 汇总 **ok=9、warn=4、fail=0**。这证明该次“服务应用失败→自动回滚→恢复前文件与数据面保留”，不证明进程中断/断电恢复、所有恢复错误、公网探测或全部拓扑。详见 [回滚状态](evidence/round147-20261217/restore-rollback/post-rollback-state.json) 与 [回滚后探测](evidence/round147-20261217/restore-rollback/post-rollback-probe.json)。

**门禁。** r147a 的全量 `go test ./... -count=1`、`go vet ./...`、CLI/deploy/xraycfg race、catalog **1,562** 和 idleleo build 全部通过；`idleleo-recover` 也构建成功，SHA-256 `ea00cd7c…25d0`。远端完整工作树中的 i18n Python 测试 **56/56 PASS**，ledger transition **17/17 PASS**。新增审计测试在未设置 `IDLELEO_LOCALE_AUDIT_DIR` 时按设计 skip，定向测试通过。本机缺少 Go 时的 13 个 i18n 错误/失败和精简远端目录缺少 workflow 的 3 个错误均为执行环境问题；补齐 Go 工具链与既有工作流文件后同一套 56 项测试通过，没有修改测试预期。日志见 [gates](evidence/round147-20261217/gates/)。

**提交与 CI。** 本轮测试/证据/报告提交为 **`bfa1f5bda70ac7318e694951bf5d041b1efd3a39`**，已推送 `work/go-hardening-parity-20261119`，对应草稿 PR #182（目标 `develop/go-native`，未合并主线）。起始 `401a78949` 的 8/8 可见成功不沿用到此 SHA。首轮 8 个 workflow 中，Privacy Guard×2、Go CLI catalog、stage gate、real-root、preview、production qualification **7 个成功**；Test Install 为 **15 success / 7 failure / 1 release-gate failure / 1 skipped**。7 个失败 job 均在 Docker Hub 镜像获取阶段退出 125：部分为 `authentication required`，其余明确为 `auth.docker.io token 429 Too Many Requests`，对应容器内测试脚本尚未执行；release-gate 是必需作业失败后的传递失败。失败日志和首轮 job 清单在 [CI 证据](evidence/round147-20261217/ci/)，原始失败不被覆盖。经具备 Actions 写权限的已有凭据，已对同一 SHA 的 7 个失败 job 执行 rerun；**attempt 2 仍全部在镜像获取阶段失败**（2 个明确 429、5 个 authentication required），没有执行对应容器内测试，release-gate 继续为传递失败。两次 attempt 的 job id、分类和脱敏日志均保留在 [CI 证据](evidence/round147-20261217/ci/)。这是当前 Docker Hub 授权/限流造成的外部验证阻断，**不能记为测试通过，也不能宣称最终 CI 全绿**；未修改镜像源、测试或门禁，未立即进行第三次重试。后续 CI 归档/路由提交 `9ba811c84cd4bc2a5a82b7b0163ec0a46b79bd1a` 的 8 个 workflow 已单独核验：Privacy Guard×2、catalog、stage、preview、production qualification **6 个成功**，Test Install 与 real-root **2 个 failure**。其中 Test Install 为 15 success、7 个镜像获取失败、release-gate 传递失败、1 skipped；real-root 在拉取 `golang:1.27.4` 时因 registry failed-login limit 退出 125。也就是说，新 HEAD 虽只有文档/账本增量，仍不能沿用前一 SHA 的 real-root 成功或宣称 8/8；完整清单和逐 job 分类见 [9ba811c84 CI 快照](evidence/round147-20261217/ci/head-9ba811c84-ci.json)。最终 CI 快照归档前的 `ba6470a0fba9b625b17aed9950992742aa400385` 再次得到 **6 workflows success / 2 failure**：Test Install 15 success、7 个镜像获取失败、release-gate 传递失败、1 skipped；real-root 仍在 `golang:1.27.4` 拉取阶段因 failed-login limit 退出 125；**0 个未分类断言失败**不等于未执行测试通过。见 [ba6470a0f 最终快照](evidence/round147-20261217/ci/head-ba6470a0f-ci-final.json)。本报告之后的最后一次快照归档提交不自我回填哈希，其最终 HEAD CI 以远端实际 check runs 为准。

34 OPS 分类及历史批准差异未重签，D2-07/D2-13、迁移/secondary、正向签名更新、公共 ACME、BBR 真实 apply/rollback、完整拓扑/旧会话、在线 Actions 和 D2/OPS 等既有开放项不被本轮证据关闭。整体仍 **NO_GO / OPEN**，Goal 保持 active，发布仍 NO。未合并 main、打 tag、正式发布或操作生产 VPS。

---

# Round146 增量：r145d 最终候选矩阵、多用户/恢复补证

以产品提交 `df8db2579` 的同一候选 **r145d / `6a683bd7…be9c4`** 在全新一次性 systemd 容器重跑真实矩阵：**65 PASS / 1 FAIL / 38 PTY**。真实安装、metadata、Xray active、baseline 与新端口 SOCKS 均为 HTTP 301/167 bytes；占用端口拒绝保持旧端口和客户端可用，443→8443 成功；添加/取消用户、故障首页、六语首页/取消、ASCII/NO_COLOR、响应式、卸载和 legacy 首页完成。唯一 FAIL 仍是旧采集器等待 `Cancel (default)`，实际为 `Default is cancel`，未改断言或门禁，也不宣称干净重跑。首次新容器漏设 `IDLELEO_ALLOW_SYSTEM_WRITES` 导致安装前置检查拒绝，该次未计入；修正后的夹具会拒绝缺少授权的运行，并把 PTY 结束与业务检查分开。

本轮补齐同候选的同 inbound 双用户选择、非 primary `visual-user`/`r145-user2` 删除预览、真实 relay，以及 TLS+WS 9443→8443 的真实 **partial** 结果。18 个契约映射的最终 VT 网格锚点和字符宽度检查 **18/18、bad=0**，并显式记录 `home-healthy` 为中文、其余 17 屏为英文；这不是六语覆盖，也不是 owner 签收。失败页最终停在真实占用端口结果，不再是后续重试输入页。独立复核确认多用户和非 primary 目标清楚、未见缺帧/冒名，同时指出“失败已回滚”仍未证明。见 [Round146 摘要](evidence/round146-20261216/summary.json)、[18 屏检查](evidence/round146-20261216/canonical-grid-check.json) 与 [覆盖账本](menu-coverage-round146.json)。

**备份恢复。** 在一次性 TLS+WS 节点先创建并验证恢复点（10 files、配置 SHA `f96d99be…fcd`），再经菜单真实添加 `restore-marker`，随后 `6→3→3→1→1` 恢复。结果页显示 **Restore completed / 10 files**，pre-restore 归档 `pre-restore-20261216T180527Z.tar.gz` 可验证；配置 SHA 回到基线，临时用户消失，原两用户保留，Xray/Nginx active。恢复后两次使用 `127.0.0.1:18080` origin 的真实客户端探测超时；Xray 日志显示 freedom finalrule 阻断该回环目标并 blackhole，本地 origin curl 直连成功，因此这是测试目标策略问题，不是缺少 Nginx `/ray/` location 的证据。随后改用 `http://example.com/` 的真实客户端探测得到 **HTTP 200 / 589 bytes**，doctor fail=0，证明该外部请求路径在恢复后可用；不外推为所有目标或所有拓扑。报告中失败探测的 `evidence=REAL_CLIENT_PASS` 经源码确认只表示真实客户端已运行，并非请求通过，消费者必须以 status 为准。没有执行恢复失败注入或自动回滚/中断恢复证明。

**BBR。** 远端内核列出 bbr，但普通容器缺少 `/proc/sys/net/core/default_qdisc`，只读 `tcp plan` 以 unsupported 退出；未执行任何宿主机 sysctl 写入。QEMU/KVM 方案因根分区不足 1 GiB 且无现成基础镜像而未强行推进，真实 apply/rollback/persistence 仍 OPEN。详见 [恢复与 TCP 边界](evidence/round146-20261216/restore-and-tcp-boundaries.json)。

Round146 证据提交 `d13348714` 的最终可见 CI 为 **7 success / 1 failure**：Test Install、stage/catalog/preview/production qualification 和两条 Privacy Guard 成功；real-root 仍在 systemd 镜像 apt 构建阶段 exit 100，未进入仓库验收脚本，具体源错误未保留，见 [CI 快照](evidence/round146-20261216/ci-d13348714.json) 与 [失败日志](evidence/round146-20261216/ci-realroot-failed.log)。后续 `1caa712e5` 又因新归档 CI 日志包含 CI runner 主目录路径而导致 Privacy Guard 与 stage gate 失败；已在 `7b6e056f9` 对 Round145/146 的 CI 日志统一脱敏，官方源 IP 替换为 `vendor-mirror`，目标目录 hygiene 为 0。**`7b6e056f9` 的最终可见 CI 为 8/8 success**，real-root 与 Test Install 均通过，见 [绿色 HEAD 快照](evidence/round146-20261216/ci-7b6e056f9.json)。这说明此前 real-root 的 apt 构建失败不是持续代码回归，但具体源错误仍未保留，不能补写根因。

整体仍 **NO_GO / OPEN**。不得从任一旧 HEAD 推断后续提交状态；CI 8/8 也不替代视觉、六语和真实业务验收。未合并 main、打 tag、发布或操作生产 VPS。

---

# Round145 增量：真实 18 屏矩阵、标题层级与证据纠错

本轮在一次性 systemd 容器中以 r142a 真实完成菜单安装、SOCKS 客户端验证、占用端口拒绝、443→8443 成功变更、真实添加/取消用户、故障首页、六语首页与取消页、ASCII/响应式、真实 relay、卸载及旧版首页。第二轮矩阵为 **65 PASS / 1 FAIL / 38 个 PTY**；唯一失败是采集器仍等待旧文案 `Cancel (default)`，实际页面为 `Default is cancel`，原始失败保留，不改记为产品缺陷，也不宣称修正后进行了一次干净全量重跑。

18 个契约屏现已都有真实 PTY 映射，但**不是同一最终提交的 18/18 重拍**：partial 来自 r142a 的真实 8443→9443 提交结果；失败页使用 r145a 的真实占用端口拒绝；标题增量来自 r145a；最终单用户页来自 r145c。中文 healthy 与英文 home-en 已分别绑定 `home-zh` 和 `home-healthy`，纠正此前共用英文帧的映射。详见 [18 屏符合性](evidence/round145-20261216/design-compliance.json)。

**标题与用户层级。** 顶级 IA 页统一为 `Idleleo / 分类`，任务子页为“父分类 / 当前任务”；维护和用户顶级页采用同一产品层级。中/法/英 40×24 实测保留动作、返回和提示符，法语长标题折行但未丢失操作。独立只读复核指出单用户 `Selected + ▸ + Primary` 重复；最终仅移除单用户行箭头，多用户显式选择仍保留箭头，Primary 保护与选择/事务逻辑不变。用户帮助页继续继承父标题。

最终产品提交 **`df8db2579`**；r145d / `6a683bd7aee8da5421c86c5ce4a06fcb391a0177b651d521997074a8034be9c4` 的全量 `go test ./...`、vet、CLI/deploy/xraycfg race、catalog **1,562** 与 build 通过，见 [门禁日志](evidence/round145-20261216/gates/r145d-full-gates.log)。中间失败的旧标题/箭头断言均按真实行为更新，没有降低测试或门禁。

**结果证据边界。** [partial 真实结果](evidence/round145-20261216/partial/result-partial-80x24.render.txt)显示配置校验通过、Xray+Nginx active、客户端未验证及无 probe verdict，不把 committed 写成客户端成功。[失败结果重拍](evidence/round145-20261216/partial/result-error-real-80x24.render.txt)来自真实 7000 端口占用，配置 SHA 前后不变、公共端口保持 9443；它证明预检拒绝与零写入，**不证明提交后故障注入或核心自动回滚**。原矩阵失败页最终网格停在重试输入页的问题已由独立复核指出并纠正映射，旧帧仍保留。

[真实前后对照](evidence/round145-20261216/before-after-r145.png)由脱敏 PTY 经 VT 网格重建，不是设计样例或物理终端照片。公开证据已替换邮箱、URI/UUID；采集器新增邮箱脱敏、逐步等待和结果 marker 超时。采集器一次错误等待 `Confirm` 的超时及最终帧问题均如实记录。

产品提交 `df8db2579` 的 **8/8 可见 CI 运行均 success**，含 Test Install、真实 root 变更验收、stage/production parity qualification，见 [CI 快照](evidence/round145-20261216/ci-df8db2579-8of8.json)。但文档提交 `8b51d34c1` 的最终可见快照为 **6 success / 2 failure**：Test Install 的 True Fresh Mode (relay) 在 apt 阶段遇到 packages.microsoft.com 403，另有 Ubuntu 镜像索引大小不一致，release-gate 因此失败；real-root 在构建 systemd 镜像的 apt-get 阶段 exit 100，仓库验收脚本尚未执行，具体源错误未保留，根因记为未证实。失败日志与 [文档 HEAD 快照](evidence/round145-20261216/ci-8b51d34c1.json)均保留，未重跑或降低门禁。CI 绿色不替代下述产品验收，后续失败也不得隐藏在产品 HEAD 的 8/8 之后。

整体仍 **NO_GO / OPEN**：同一最终 SHA 的完整 18 屏、同 inbound 多用户选择、最终 SHA 非 primary 删除预览、全任务×六语×尺寸、owner 视觉签收、真实恢复/回滚、BBR 支持内核、迁移/secondary、正向签名更新、公共 ACME、在线 Actions 与 D2/OPS 等仍未关闭。详见 [Round145 覆盖账本](menu-coverage-round145.json)、[视觉记录](visual-review.md) 和 [Agent 记录](agent-handoffs.md)。未合并 main、打 tag、发布或操作生产 VPS。

---

# Round144 增量：语言、用户与 ASCII 屏幕刷新

在一次性单用户节点以 r142a 真实 PTY 重拍中文语言页、用户列表、添加用户输入、取消结果和 ASCII 首页。添加与删除均未确认，用户配置未发生变更。唯一用户为 primary，因此 `R` 正确显示“受保护、不可删除”，**没有拍到非 primary 删除确认**；Round133 的双用户删除预览仍只是旧 SHA 证据。公开副本已将显示邮箱替换为保留示例别名。见 [Round144 证据](evidence/round144-20261216/summary.json)。

独立 Goal 完成审计再次确认 **NO_GO / OPEN**：当前新增功能不关闭整体 18 屏 owner 签收、全任务六语矩阵、真实恢复/BBR/迁移等环境证据、在线 Actions 与 D2/OPS。`cb01640a5` 的可见 CI 为 8/8 success，但 CI 不能替代上述验收。

---

# Round142–143 增量：局部密度改善与当前 SHA 代表屏

对象中心标题、说明和分类提示完成六语压缩。真实 40×24 重拍显示中文标题由两行降为一行、英文说明由三行降为两行；其他语言仍有合理折行，不据此宣称整体视觉签收。见 [Round142](evidence/round142-20261216/summary.json)。

随后用 r142a 重拍中英首页、维护、设置、终端页等 **7 个代表屏**。证书过期首页虽增加建议块，完整 VT 网格确认 40×24 下七个导航项、页脚和提示符均可见；维护页保持五组任务，更新检查/应用分离说明清楚。该轮**不是完整 18 屏重拍**：new/legacy/relay/fault/users/port/result/language/ASCII 及 typed ok/error/partial 仍需绑定最终 SHA 的可复用采集夹具。见 [Round143](evidence/round143-20261216/summary.json)。

整体仍 **NO_GO / OPEN**，owner 未签收，完整六语全任务矩阵和真实业务验收未关闭。

---

# Round140–141 增量：设置可达性与 TCP 任务聚合

**设置页。** 保持旧 `1 语言 / 2 帮助 / 3 版本` 位置不变，追加 `4 终端与兼容性`、`5 高级 CLI 命令索引`。终端页显示本次会话真实检测到的尺寸、TTY、颜色、重绘和 ASCII 状态；明确这些是启动环境选项而非本页持久化偏好。高级索引列出实际命令组与 `--help` 用法，不要求普通用户填写 validator/systemd 路径。两页在安装元数据未知时也可用，不执行任何业务命令。独立审查指出的旧编号错位、Known 状态和 `cert` 命令组错误已修复。r140b / `619327b4…daec` 全量门禁通过，真实 40×24 三帧完整，见 [Round140 证据](evidence/round140-20261216/summary.json)。

**TCP/BBR。** 状态页新增 `P 预览 / A 应用 / U 回滚`，分别复用已有 `tcp-plan`、`tcp-apply`、`tcp-rollback` 事务流程，没有复制 sysctl 或回滚逻辑。14 个 `TestMenuTCP*` 全部通过，包括“状态页 P → 计划页等待输入，不会误 apply”。r141a / `70aaafbc…d6c4` 全量门禁通过；真实 PTY 捕获状态、内核不支持时的计划阻止和回滚默认取消确认，未确认任何写入。因此只证明入口、安全阻止与导航，**不证明真实 BBR 应用、回滚或持久化**，见 [Round141 证据](evidence/round141-20261216/summary.json)。

整体仍 **NO_GO / OPEN**：持久终端偏好、新设置页六语 PTY、BBR 真机/支持内核、恢复执行与回滚、18 屏整体设计签收、完整六语全任务矩阵、公共 ACME/多拓扑/secondary、在线 Actions 二次无变化、D2/OPS 等仍未关闭。

---

# Round138–139 增量：封禁分页、阻断开关与对象编辑闭环

本轮产品提交为 **`a340e1061`、`13085c018`、`3040818af`**，catalog 增至 **1,548**；最终候选 **r139d/r139e / `bf246f4067c1dcd336b6fef349b0ba1b1239af511583449ff32c89e66d2dc340`** 的全量 `go test ./...`、vet、CLI/deploy/xraycfg race、catalog 与 build 通过。`13085c018` 和 `3040818af` 的可见 CI 均为 **8/8 success**；CI 绿色不替代整体设计、六语和真实业务矩阵验收。

**Fail2ban 分页修复。** 独立复核发现固定 8 项步进会在矮终端缩减页容量后跳过对象。最终改为从实际 `end` 推进并保存 `previousStarts`，数字只映射当前可见行。真实 40×12 PTY 中第一页显示 4 项，`A` 从底层第五项继续，`Z` 精确返回，再次前进后选择并解封目标，core 与 live Fail2ban 列表确认成功。见 [Round138 证据](evidence/round138-20261216/summary.json)。

**阻断策略从只读状态进入可操作闭环。** 状态页新增 `E`（ADS/私网 IP/BT 开关）与 `O`（国家/地区、自定义域名、自定义 IP），保留既有 `A` 应用与 `D` 诊断。对象页显示三类数量，支持批量校验添加、当前页编号删除、默认否确认、自定义列表启停；编辑只保存，不自动重启。返回状态页会重新读取报告，`A` 对完全空的有效策略在确认前解释并拦截。core 既有“清空项目不自动改变 enabled”语义保持不变，菜单在删除末项时给出停用/继续添加指引。真实 PTY 完成 BT 保存→返回刷新→apply→Xray active/1 条自有规则，以及国家 `ZZ` 添加/删除、`blocked.example` 添加/启用、空列表保护和空策略 apply 拒绝；清理后配置 SHA 恢复 `7375475e…b1003`，`ownedRuleCount=0`。

**真实截图与设计边界。** [中文 40×24 对象中心](evidence/round139-20261216/screenshots/zh-40x24-object-hub.png)、[英文](evidence/round139-20261216/screenshots/en-40x24-object-hub.png)及其他四语 PNG 均来自真实 PTY 字节经 VT100 网格渲染，不是设计样例。六语画面均保留动作与提示符、无未解析键；但长标题在 40 列换两行、下部留白较多，信息密度和标题层级与 SCREEN_SPEC 仍有差距，故该新页面只评 **PARTIAL**，不宣称 18 屏或 owner 签收。波斯语原生 shaping/阅读顺序、Windows ConPTY、移动 SSH 与全任务六语矩阵仍未验证。

整体仍 **NO_GO / OPEN**：TCP/BBR、secondary balance、更多真实 jail/攻击类型、恢复执行与回滚、正向签名更新、公共 ACME、完整拓扑、在线 Actions 二次无变化运行、D2/OPS 等未关闭。详见 [Round139 覆盖账本](menu-coverage-round139.json)、[Round139 证据摘要](evidence/round139-20261216/summary.json) 与 [CI 快照](evidence/round139-20261216/ci-3040818af-8of8.json)。未合并 main、打 tag、发布或操作生产 VPS。

---

# Round137 增量：Fail2ban 封禁对象列表与真实菜单解封

本轮把“误封后必须先记 jail/IP、再使用 CLI”的恢复断点接入状态页 `B`。复用既有 `fail2ban banned` JSON 与 `UnbanFail2banIP` core，没有新增第二套封禁管理逻辑。状态总览和各 jail 计数详情仍不显示 IP；只有用户主动进入 `B` 后，才严格解析每个 jail 的 `bannedIPs`，要求数组长度与 `currentlyBanned` 一致、地址合法且无重复。选择页每页 8 项，支持 N/P、非法编号本地重试和 0 取消；确认页只移除选定封禁，并明确“不加入信任忽略列表”。结果校验 jail/IP、unbanned/alreadyAbsent 和 remainingIPs，若目标仍在列表中则显示无法确认，不返回假成功。

真实环境使用一次性 TLS 容器中的产品 `fail2ban install`：nginx-badbots 与 nginx-botsearch 写入并启用，sshd 和缺少日志的 Nginx jail 按原因跳过。向 nginx-badbots 注入 TEST-NET-3 保留地址 `203.0.113.250` 后，r137b 真实 PTY 完成 `状态 → B → 1 → 确认`；core 解封并复查，结果页显示剩余 0，独立 `fail2ban-client status` 同样为 Currently banned=0、Banned IP list 为空。没有操作 SSH、真实攻击封禁或生产主机。

审查前自查发现中文/韩文成功与确认译文把 IP/jail 占位符顺序写反，已修正并新增六语“IP 必须在 jail 前”的语义测试。状态页旧提示仍要求用户使用高级 CLI，也改为“按 B 查看或解封”；r137c 在解封后以 0 封禁状态重拍新提示和空列表。最终 **r137c / `df09988677b998bbcedea0d4c12b64b5fe55b8fdefa7a5f71e2644337b8fb2a3`** 全量 test/vet/race/catalog 1,515/build 通过。真实有封禁/解封帧绑定 r137b `ecd981c4…a4d9d`，r137c 只改变状态提示并增加顺序测试，不把空列表帧冒充解封瞬间。

整体仍 **NO_GO / OPEN**：只验证一个 Nginx jail 的手动注入封禁，未覆盖 SSH、真实攻击流量、其他 jail、超过 8 个对象的真实分页、六语真实 PTY 或阻断策略编辑。详见 [Round137 账本](menu-coverage-round137.json) 与 [证据摘要](evidence/round137-20261216/summary.json)。

---

# Round136 增量：配置编辑结果去重、六语窄屏回归与备份创建/校验

本轮产品提交 **`a75d798cf`**，测试补强提交 **`06c319953`**，catalog **1,504**；最终产品候选 **r136b / `e3d46fe168d35ab88375b42f017b3adbc678ab4dd554aed3e2d1889e627f8fb0`** 全量 test/vet/CLI+deploy+xraycfg race/catalog/build 通过。真实 gRPC 编辑页暴露出 `Configuration committed` 同时作为标题和绿色勾选项的重复；独立审查又指出 probe 成功时“client request verified”标题会与下方 client-ok 行再次重复。最终按 SCREEN_SPEC 改为：未验证时标题为“配置已提交，业务验证未完成”，probe 通过时标题为稳定的“修改已完成”；下方分别保留“配置校验通过”、服务状态和唯一客户端检查行，不让 COMMITTED 冒充数据面成功。六语测试覆盖两种状态、参数与唯一 client-ok 行，且 40×24 无需滚动、无未解析键。

真实业务复验使用 r136a 在一次性 TLS 节点把 gRPC serviceName 改为 `team.grpc-v2`，随后真实客户端经 Nginx/TLS 得到 HTTP 200 / 589 bytes，Nginx 仍指向 `/team.grpc-v2`。该 v2 帧绑定 r136a，不冒充最终 r136b；r136b 的变化仅是结果标题从 clientOK 改为通用 completed，全量门禁与定向测试通过。before/after 对照使用 r134b/v1 与 r136a/v2 两次真实 PTY，见 [对照页](evidence/round136-20261216/before-after.html)。

D2 备份链路补证：r136a 在同一节点真实创建备份 **10 files / 6064 bytes**，随后在独立 PTY 的归档列表选择刚创建的 `manual-20261216T012803Z.tar.gz`，core 校验返回 **10 entries**，创建时间一致。没有执行恢复，因此不证明恢复/回滚。采集器两次等待词错误导致记录/最后一帧未按原计划保存；最终使用完整的创建 raw 帧和同一归档的列表/校验 raw 帧，过程在 `CAPTURE-NOTES.txt` 保留，不宣称采集器干净退出。

整体仍 **NO_GO / OPEN**：这只是局部结果层级与备份证据改善，不是 18 屏整体视觉签收或六语全任务矩阵。r136 产品 HEAD 的 CI 以最终快照为准；Round135 证据 HEAD `0c22b8d8e` 已取得 8/8 visible success，不替代新产品提交的 CI。详见 [Round136 账本](menu-coverage-round136.json)。

---

# Round135 增量：gRPC+Nginx/TLS 真实菜单、客户端差分与 Nginx 日志 reopen

本轮没有新增产品代码，继续使用 **`71a0a2b20` / r134b / `8423e4f2…1ca52`**。在一个一次性 privileged systemd 克隆中复刻既有 TLS+WS 节点的可变配置、证书、Xray/Nginx 与服务账户；Nginx TLS 监听 8443，Xray 仅监听 loopback，未发布额外 Docker 端口。r55 只进行只读对照，Xray/Nginx MainPID 与 config/Nginx SHA-256 均未变化。测试证书已过期，客户端显式固定该叶证书，因此这不是公共受信 ACME 或公网 DNS 验证。

**WS→gRPC 与菜单 serviceName。** 先执行 dry-run，报告明确列出 `affectedServices=[nginx,xray]`、`xray -test`、`nginx -t` 和 `runtime config + nginx front` 回滚范围；真实 apply 返回 `nginxUpdated=true`、`nginxVerified=true`，两服务 active，默认 `idleleo-grpc` location 与 upstream 生成。随后经真实 PTY 进入 `1 → 5 → 3 gRPC service name`：非法值 `bad/name` 在本地被拒绝且未进入 dry-run；`team.grpc-v1` 经预览确认后 apply。Xray `grpcSettings.serviceName` 与 Nginx `location /team.grpc-v1` 同步改变，`grpc_pass grpc://xray-grpc-server` 保留，`nginx -t` 成功，metadata 的 runtime SHA 匹配。结果页仍显示“客户端连接未验证”，没有把 committed 冒充客户端成功。5 帧原始 PTY、VT 文本/PNG 已归档，见 [PTY 清单](evidence/round135-20261216/grpc/pty/records.json)。

**真实客户端新旧差分。** 复用真实 Xray 26.11.9 客户端和内部 `clientprobe`，经 Nginx/TLS 请求 `http://example.com/`。默认 serviceName 单次探测为 **HTTP 200 / 589 bytes / Example Domain**；菜单修改后，旧 `idleleo-grpc` 链接连续两次失败，新 `team.grpc-v1` 链接连续两次 **HTTP 200 / 589 bytes**。这证明在该单 inbound 拓扑中，location/serviceName 重建确实改变了数据面，而不是只改了 JSON 文本。旧链接失败是该拓扑的阴性对照，不外推为所有 gRPC 路由或客户端行为。详见 [脱敏探测摘要](evidence/round135-20261216/grpc/probes.json)。

**Nginx 日志段与 postrotate。** 同一容器复制真实 logrotate 3.22.0 与 systemd 单元后，产品 enable 写入 Xray/Nginx 两段配置及 `ReadWritePaths=-/usr/local/nginx/logs` drop-in。两次手工初始化 `/var/lib/logrotate/status` 失败（先缺父目录，后缺 `logrotate state -- version 2` 头）均发生在实际轮转前，已保留；补齐标准状态后真实 service `Result=success / ExecMainStatus=0`，`access.log` 轮转为 `access.log.1.gz` 且 gzip 完整性通过，新文件为 `0640 idleleo-nginx:idleleo-nginx`。postrotate 执行 `nginx -s reopen` 后，再次真实 gRPC 请求 **HTTP 200 / 589 bytes**，新 access.log 继续写入 `POST /team.grpc-v1/Tun 200`，Xray/Nginx 保持 active。这关闭了“真实 Nginx postrotate/reopen 与该路径写权限”的单节点证据，但不覆盖其他 Nginx 部署形态或所有日志权限组合。

整体仍 **NO_GO / OPEN**：这只是单 primary inbound、单节点、固定测试证书的 gRPC/TLS 验证；公网 DNS/公共 CA、多 inbound、relay/balance、其他 transport、移动客户端、故障注入自动回滚、自然周 logrotate、完整六语/18 屏/owner 视觉、secondary/迁移/旧会话、Windows/原生 RTL、在线 Actions、D2 与正式 OPS 未关闭。详见 [Round135 账本](menu-coverage-round135.json) 与 [证据摘要](evidence/round135-20261216/summary.json)。未合并 main、打 tag、发布或操作生产 VPS。

---

# Round134 增量：logrotate 真实到期轮转、三态 timer 与部分失败透明性

本轮关闭的是日志轮转这一具体功能证据，不是整体终端产品化 Goal。产品提交 **`71a0a2b20`**，最终候选 **r134b / `8423e4f294a4e16481886c05eb3369f221f64b12b348b876173e8c712b61ca52`**，catalog **1,503**。r134b 的全量 `go test ./...`、`go vet ./...`、CLI/deploy/xraycfg race、catalog 与 build 均通过，见 [全量门禁日志](evidence/round134-20261216/gates/r134b-full-gates.log)。149 个 Git 跟踪产品 Go 源文件通过同一用户消息扫描器；本地未跟踪的历史 `* 2.go/* 3.go` 副本被显式排除，完整 CI 源发现仍以干净工作树为准。

**真实 systemd/logrotate 验证。** 在一次性 privileged Ubuntu 24.04 容器运行 `/sbin/init`，使用真实 systemd 255 与复制进来的 logrotate 3.22.0；未操作生产 VPS，也未改变该容器的 Xray 流量配置。真实菜单经共享 core 写入并校验受管配置与 service drop-in，`logrotate.timer` 为 active/enabled，JSON 返回 `timerActive=true`、`timerStateKnown=true`。将 `/var/log/xray/access.log` 的状态日期回拨 8 天后，真实 `logrotate.service` 完成 copytruncate：活动日志归零并生成 `.1.gz`。连续 6 个到期代次均为 `Result=success / ExecMainStatus=0`，归档数稳定为 3，`.1/.2/.3` 内容依次为 generation-6/5/4，证明 Xray access 段的 `rotate 3`、压缩和保留策略。禁用经真实 PTY 删除 **2 个受管文件**，3 个归档保留，timer 未被停止或禁用，最终仍 active/enabled。原始事实见 [运行状态](evidence/round134-20261216/logrotate/runtime-state.txt)、[到期轮转记录](evidence/round134-20261216/logrotate/retention-exercise.log) 和 [最终 PTY 清单](evidence/round134-20261216/pty-r134b/records.json)。

这里的“到期”是**回拨状态日期后调用真实 service 的到期模拟**，不是等待完整一周自然触发；已观察 timer 的 active/enabled、LastTrigger/NextElapse 和手动到点 service 执行，不能写成自然周调度已完整等待验证。上述保留证明针对 Xray access 段；Nginx 段的 `postrotate`/`nginx -s reopen` 与真实 Nginx TLS 部署下 `ReadWritePaths` 尚未单独实测。第 7 次高频手动 restart 触发 systemd `start-limit-hit`，此前已有 6 次成功到期轮转；`reset-failed` 后再次成功且 timer 保持 active。该限制由测试频率诱发，保留原始 journal，不改记为产品配置失败，也不据此宣称 timer 永久健康。

**独立审查与修复。** 只读审查先指出无 MAJOR、3 MINOR：① enable 已先操作 timer、后续写配置失败时返回空报告，丢失部分状态；② disable 确认页无条件称 timer “保持启用”；③ 普通文本输出无法区分 known inactive 与 unknown。主 Agent 先补 RED，再改为具名报告返回：进入实际步骤后的错误保留 `partial`、已写路径/删除项与 timer 观测；CLI 在 partial 失败时仍返回非零，同时把同一 JSON 写到 stdout，菜单显示“部分状态、无回滚或完整成功保证”及已知事实。确认页改为“不会停止或禁用 timer”，不再预设当前 enabled；sandbox/查询失败统一 unknown，known inactive 单独表述；文本输出增加稳定 `timerState=unknown`。新增 core/CLI 回归覆盖 enable 校验失败、disable 第二个文件删除失败、菜单 partial 和文本/JSON 分流。原审查者限定复核结论为 **三项静态 CLOSED，无新的可证实 MAJOR/MINOR**；其未运行 Go 测试或真实 systemd，也未批准 Goal。

另用真实故障注入把受管配置路径替换为目录，使 rename 失败：实际 CLI rc=1，stdout JSON 保留 `partial=true`、`timerActive=true`、`timerStateKnown=true`，stderr 给出失败原因；真实 PTY 显示失败、部分状态和 active timer。取证后已删除注入目录并确认两个受管路径均不存在，见 [partial JSON](evidence/round134-20261216/logrotate/partial-failure.json) 与 [partial PTY](evidence/round134-20261216/pty-r134b/partial-record.json)。这证明状态透明性，**不证明自动回滚**。

**六语与视觉边界。** 最终采集 6 语 × enable/disable 确认/结果共 **24 个 40×24 真实 PTY 帧**，均绑定 r134b。VT 网格检查 24/24 无超过 40 终端单元格的行、无未解析 `menu.*` 键；中文 PNG 首次因渲染器缺 CJK 字体而为方框，已用 Round133 的字体回退重新生成。首轮一次 disable 导航少进入 `T→6`，停在日志查看页，不计入通过；一次脚本复用导致原始帧文件名覆盖，已修正并重新采集，失败尝试只作为过程问题保留。40 列下部分标题仍换行、部分 breadcrumb 有额外空行，因此这不是设计完美或 owner 签收，也不是六语全任务/全尺寸矩阵。见 [六语验证](evidence/round134-20261216/pty-r134b-locale-final/validation.json) 与 [覆盖账本](menu-coverage-round134.json)。

**CI 与总体结论。** `71a0a2b20` 的 8 条可见运行为 **7 success / 1 failure**。Test Install 的 Minimal Bootstrap 在拉取 `debian:13-slim` 时遇到 `auth.docker.io` token POST **403**，`docker run` exit 125，仓库测试脚本尚未执行；`release-gate` 因必需作业失败而失败。该运行未重跑，未改 apt 源、镜像、测试预期或门禁，见 [CI 快照与失败日志](evidence/round134-20261216/ci/head-71a0a2b20.json)。上一基线 `a1046d51e` 的 packages.microsoft.com Ubuntu 26.04 InRelease 403 也继续保留，不混同为同一故障。

整体仍 **NO_GO / OPEN**：自然周触发与真实 Nginx postrotate、gRPC+Nginx/TLS 数据面、owner 视觉接受、全部真实任务×六语×尺寸矩阵、公共受信 ACME、完整拓扑/客户端、secondary/迁移/旧会话、Windows/mobile/原生 RTL、在线 Actions 增量翻译、D2 与正式 OPS 仍未关闭。Goal 保持 active；未合并 main、打 tag、正式发布或操作生产 VPS。

---

# Round133 增量：最终 18 屏、六语矩阵与结果语义修正

本轮以 `dcc8dee2d` 为基线，先重拍 18/18 契约屏并核对真实来源，再由独立设计 Agent 逐屏对照 `SCREEN_SPEC.md`。初审为 **11 PASS / 6 PARTIAL / 1 FAIL**：新增、旧版、故障、relay、添加用户、移除预览、端口预览、取消、语言、英文和 ASCII 等屏通过；主要差距集中在“客户端已验证但服务未确认却显示全部成功”、结果详情/返回动作不完整、用户对象上下文不清，以及维护与端口预览的信息密度。初审不是 owner 签收，也没有把 typed 结果页当成真实事务。

产品修复分三次提交。`25e78d6a1` 修正结果标题与服务拓扑判定：只有该拓扑要求的 Xray/Nginx 均为 known/active，才允许“端口、服务和客户端检查均通过”；direct 不会被一个 active Nginx 掩盖 inactive/unknown Xray，两项都 N/A 的空 root 也不能证明服务健康。`94cd08544` 根据独立代码复审补齐详情：`2` 始终打开非空的端口变化/事务状态及报告或 stderr，NO_CHANGE 明确显示“无变更”，不再重复箭头或保留旧语言缓存；新增真实 `2 → 详情 → 0` 回归。`5d3393123` 根据定向设计复核给客户端成功但服务未知的结果页增加直接诊断入口，并把维护父组明确标为“更新：状态/检查/确认后应用”，三个动作仍留在独立子页。用户列表在选择前后都明确“先选编号，再用 S/C/U/R 操作该用户”。这些改动只在展示/交互适配层，未重写业务 core，未改变 CLI/JSON schema、事务、锁、权限或回滚机制。catalog 为 **1,501**。

`94cd08544` 的候选 **r133d / `18497599071cf9f0b382695ca88ff7c12d2fce31b7b2ae5383468a6bbffcfa65`** 通过全量门禁，且该提交 **8/8 可见 CI success**，见 [r133d 门禁日志](evidence/round133-20261216/gates/r133d-full-gates.log) 与 [CI 快照](evidence/round133-20261216/ci/head-94cd08544-8of8.json)。最终候选以 `5d3393123` 的 **r133e** 为准，其门禁和最终 HEAD CI 在本文末尾补记；r133b/r133c 的过程门禁和失败 harness 记录未改写成最终通过。

证据方面：

- **18/18 契约屏**均有本轮最终公开帧：15 屏绑定 r133d，relay、maintenance、result-ok 在定向复核后用 r133e 重拍；每屏保留各自 SHA。另有 120×40 首页。故障屏为一次性容器内真实停止/启动 Xray，恢复后 active，配置 SHA 保持 `49cb9b46…d64d`。new/legacy/relay/users/remove/result 等受控来源逐屏标注，不代表 18 次真实写入。详见 [Round133 屏幕矩阵](design-screen-matrix-round133.json)。
- **252 个导航/取消 PTY 帧**：6 语 × 40/80/120 列 × 24/40 行 × 首页/语言/用户列表/选中/移除预览/添加用户/取消，每语言 42 帧；结构、提示符和隐私扫描无问题。导航页在 r133b→r133d 间未改变，清单明确记录 r133b 绑定，不伪装成每帧都由 r133d 重跑。见 [六语导航截图索引](evidence/round133-20261216/locale-matrix/index.html)。
- **108 个结果 PTY 帧**：6 语 × 6 尺寸 × ok/error/partial；107 帧由 r133d、英文 80×24 ok 由 r133e 经真实 `menuShowPublicPortResult` 交互循环渲染并确认 `0` 返回。它们是 typed state 显示夹具，**没有执行对应事务、回滚或客户端探测**，不能作为真实业务结果；公开副本仅裁去 Go test harness 的 RUN/PASS 标记，产品画面保留。
- **144 个布局模型组合**：6 语 × 3 列宽 × 2 高度 × 首页/ok/error/partial，无超宽、超高或裸键。这是 Go 页面模型，不是 PTY 截图。
- **真实数据面**：r133d 在一次性 Reality 节点执行只读 `--json doctor --client-probe`，返回 `REAL_CLIENT_PASS`、HTTP 200 / 64 bytes、services ok，配置 SHA 未变；doctor rc=0 仅指本次请求/相关检查，不代表所有拓扑或所有 doctor 项。见 [客户端摘要](evidence/round133-20261216/core/r133d-real-client-probe.json)。

证据渲染使用 pyte/VT 网格和 CJK/阿拉伯字体回退；中文方框问题已定位为首选字体缺字并重新渲染，不是产品语言缺字。原始帧已用等长稳定别名替换测试邮箱和第二用户名，PNG 由脱敏后的字节重建。原生 RTL shaping/阅读顺序、真实终端字体、Windows ConPTY、手机 SSH、物理终端仍未实测，不能由这些 PNG 替代。

整体仍 **NO_GO / OPEN**：owner 视觉接受未授予；全部真实任务×六语×尺寸矩阵、logrotate timer/保留、gRPC+Nginx/TLS 数据面、公共受信 ACME、完整拓扑/客户端、secondary/迁移/旧会话、在线 Actions 增量与第二次无变化、D2 和正式 OPS 账本仍有未关闭范围。详见 [Round133 覆盖账本](menu-coverage-round133.json)、[视觉记录](visual-review.md) 与 [Agent 记录](agent-handoffs.md)。Goal 保持 active；未合并 main、打 tag、正式发布或操作生产 VPS。

---

# Round132 增量：Reality 私钥轮换进入菜单

在 shortId 管理页新增 `4 Rotate Reality private key`：先执行真实 dry-run，再展示“所有客户端在切换新链接前断开、旧链接无法保留”的高风险警告；必须精确输入 `rotate-reality-key`，错误短语仅本地重试，`0`/EOF 不 apply。确认页不显示旧 URI，apply 复用 core 的 `--rotate-reality-private-key --confirm-reality-rotation … --yes`，结果区分 committed、新链接 `ok` 探测、失败和独立 rollback probe，并继续使用 Round131 的 URI/UUID/sid/pbk 脱敏。catalog 增至 **1,500**，六语确认页通过 40/80/120 列 × 24 行高度与行宽模型检查。

真实一次性 Reality 节点完成 dry-run、错误短语拒绝、正确短语 apply：私钥确实改变，Xray active，新链接 core 探测返回 `ok`。随后停止 Xray、恢复测试前保存的原 config/metadata 与权限并重启，配置回到 SHA `49cb9b46…d64d`；使用 dry-run 时保存的**原始旧 URI** 经真实 Xray 客户端请求得到 **HTTP 200 / 64 bytes**。这是一次性节点的显式备份恢复验证，**不是**产品能撤销已提交私钥轮换或让旧链接在正常轮换后继续工作的证据；故障注入后的 core 自动回滚与 old-link rollback probe 仍未真实执行。

产品提交 **`27594e84a`**。独立审查未发现 MAJOR，但指出两项 MINOR：公共输入层的 `TrimSpace` 会接受带首尾空格的“精确短语”，以及两个未使用的报告字段与“不携带凭据”注释不一致。后续修复为短语页启用 `PreserveOuterSpace`，带空格变体现在会被拒绝；`0` 与 `?/L` 的导航仍可用，未使用字段已删除，并补原始 JSON URI 泄漏与空格拒绝测试；限定复核两项均 **CLOSED（静态）**，修复提交 `1e59f09a4`，r132b 全量门禁通过，SHA-256 `1618e8ec…6f122`。r132a 的全量 `go test ./...`、vet、CLI/deploy/xraycfg race、catalog 与构建已完成；构建首次遇到 ENOSPC，清理已被替代的 r131a 候选后重试成功，SHA-256 `45645e1e…ffcb`，与 PTY 二进制一致，日志保留重试。详见 [Round132 账本](menu-coverage-round132.json)、[3 帧 PTY](evidence/round132-20261216/pty-rotate/capture-records.json) 和 [旧链接恢复探测](evidence/round132-20261216/core/restored-old-link-probe.json)。整体仍 **NO_GO / OPEN**：timer、gRPC+Nginx、最终 SHA 的 18 屏与六语全状态、owner、公共 ACME、Windows/mobile、RTL、secondary/OPS/D2 等未关闭。

---

# Round131 增量：独立审查发现的 Reality 诊断泄漏已修复

独立只读审查在 Round130 diff 中指出一个 **MAJOR**：探测/回滚报告直接进入结果页时，core 若回显被拒绝的分享 URI，可能连带暴露 UUID 和 sid/pbk。修复新增统一的 `menuRealityDetail`：先移除完整 `vless://` URI，再复用 `host.RedactDiagnostic`、终端控制符清理和首行限制；auto/remove 的 probe、rollback、failure detail 与 stderr 全部经过该路径。新增两条流程的泄漏回归、remove 成功/仅 committed 文案以及选择/确认处 EOF 不 apply 测试。限定复核将 MAJOR/MINOR 标为 **CLOSED（静态 diff）**，测试由主 Agent 实际运行，不等于整体验收。

r131a 的 `go test ./...`、vet、CLI/deploy/xraycfg race、catalog 1,489 均通过。最后构建首次因宿主机磁盘满（ENOSPC）失败；只清理本轮已被替代的四个旧候选二进制后，`go build` 成功，SHA-256 `cfc70bb7…ed14`，日志保留初次失败和重试。修复产品提交 `e842de230`。`e842de230` 的可见 CI 为 7/8 success：Test Install 中既有 Bash Rill `candidate-guard` 出现 5 秒超时，随后该运行 cancelled，`release-gate` 仍 success；失败日志已保留，未通过改超时或无关脚本来消除。证据提交 `025c70ed8` 的 **8/8 可见运行全部 success**，Test Install 重跑通过（23 job success、1 skipped），见 [CI 快照](evidence/round130-20261216/ci/final-025c70ed8.json)；后续仅更新文档/CI 快照的提交另行核验。`50d27869e` 的 8/8 则属于修复前证据 HEAD。详见 [Round131 账本](menu-coverage-round131.json)。

整体仍 **NO_GO / OPEN**；Round130 的功能与边界继续有效，私钥轮换、Nginx/timer、六语全矩阵、最终 18 屏、owner 与其他 Goal 阻断未关闭。

---

# Round130 增量：Reality 选中 ID 移除进入菜单

本轮把此前仍为 CLI-only 的“移除指定 shortId”接入普通 Reality 编辑流程：`1 节点与分享 → 5 编辑传输与域名 → 3 管理 Reality short ID → 3 移除选中 ID`。对象来自真实只读列表，编号越界只在本地重试；dry-run 显示目标、失效后果和 Xray 重启风险；apply 前必须精确键入所选 ID，而不是普通 y/N。唯一 ID 另显示“先迁移客户端，否则现有链接可能全部失效”的警告，但本轮没有真实删除唯一 ID，只验证警告与取消。

真实 PTY 在一次性 Reality 节点完成临时第二 ID 的选择、错误键入重试、精确确认和删除。结果仍为 1 个 ID，core 对结果配置的 VLESS+Reality 请求返回 `ok`；配置恢复原始 SHA `49cb9b46…d64d`，metadata 匹配，Xray active。zh/fr 40×24 最终帧完成 dry-run 确认并取消，英文 80×24 完成真实删除。此前长底部 prompt 造成的窄屏溢出已通过压缩正文和短 prompt 修复；六语 × 40/80/120 列 × 24 行的确认页模型高度与行宽检查通过。早期溢出帧保留在 `pre-prompt-fix/`，不冒充最终通过截图。

结果文案也改为按证据分层：只有 `realityProbe` 明确以 `ok:` 开头才显示“事务已接受且客户端探测成功”；仅有 committed 时仍提示需要分发/验证，不把通用免责声明与成功探测混写。私钥轮换**仍为 CLI-only**，本轮没有实现其 typed phrase、旧链接披露和回滚探测菜单。gRPC 结果页重复 “Configuration committed” 的文案也留待后续共享结果页打磨。

产品提交 **`1082e4fce`**；最终源码候选 **r130c** 已通过全量 `go test ./...`、vet、CLI/deploy/xraycfg race、catalog 1,489 和构建，SHA-256 `489515e0…86558`，见 [r130c 日志](evidence/round130-20261216/gates/r130c-full-gates.log)。r130b 也曾完整通过并构建 `e6afb634…b7440`，最终 r130c 只额外包含一个 fail-closed 索引 guard。独立审查随后发现 Reality 探测/回滚诊断中的 share URI 可能回显，故 r130c **不是最终可交付代码**；Round131 已补统一脱敏、URI/UUID/sid/pbk 泄漏回归、remove 三态文案和 EOF 不 apply 测试，最终以 r131 门禁与新提交 CI 为准。`50d27869e` 的 8/8 可见 CI success 仅属于该修复前证据 HEAD；`1082e4fce` 的一条 Privacy Guard 曾因后续推送取消，历史保留。详见 [Round130 覆盖账本](menu-coverage-round130.json) 与 [最终 PTY 清单](evidence/round130-20261216/pty-final/capture-records.json)。整体仍 **NO_GO / OPEN**：私钥轮换、timer-active、gRPC+Nginx、最终 SHA 的 18 屏与六语全状态、owner 视觉、公共 ACME、Windows/mobile、原生 RTL、secondary/OPS/D2 等阻断未消失。

---

# Round129 增量：四项真实事务补证与恢复

本轮没有修改产品代码，统一使用 **r128a / `689578da…2e26`** 真实 Go 二进制，产品提交仍为 `aa8aa7c90`，catalog **1,474**。r128a 的全量 test/vet/race/catalog/build 已在隔离门禁中通过；本轮没有新代码，因此不宣称重新执行了一轮全量门禁。报告基线 `6b7ea26bb` 的 8 条可见 CI 运行（七个主工作流及一次 Privacy Guard）全部 success。以下结论只 supersede 对应历史 `NOT_PROVEN`，不把整体 Goal 改成通过。

- **日志轮转：真实启用与禁用成功，timer 仍未证明。** 在一次性 systemd 容器中，菜单确认后 core 实际写入并验证受管 logrotate 配置和 service drop-in；结果页明确显示 sandbox root 未触碰 systemd timer，没有宣称 timer 成功。随后真实禁用删除 **2 个受管文件**，归档和既有 timer 设置未动，最终两个文件均不存在。容器原本缺少 logrotate，本轮仅从宿主机复制二进制及 `libpopt`，未在宿主机安装软件包。真实 `logrotate.timer` 启用/active、到期执行和归档保留仍未验证。见 [5 帧 PTY 清单](evidence/round129-20261216/pty-rotate/capture-records.json)、[启用结果](evidence/round129-20261216/pty-rotate/rendered/03-enable-result.render.txt) 与 [禁用结果](evidence/round129-20261216/pty-rotate/rendered/05-disable-result.render.txt)。
- **gRPC：菜单成功 apply，并由独立真实客户端探测补证；Nginx 重建仍未证明。** 一次性节点先由共享 core 完成 WS→gRPC 的前置转换，再经真实菜单把 serviceName 改为 `team.grpc-v1`。配置 SHA `29439129…39056`、metadata 匹配、Xray active；通用编辑结果页仍如实写“客户端连接未验证”。随后 `doctor --client-probe` 对 `127.0.0.1:18087` 返回 **REAL_CLIENT_PASS / HTTP 200 / 64 bytes**。该 doctor 总体 rc=1，因为容器磁盘不足及陈旧锁/缺 GeoData 等检查未通过，不能写成“doctor 全绿”。原 WS 配置与 metadata 已恢复到 SHA `0d7b0bc9…d5d5`，属主/权限恢复，Xray 重启后 active。**此拓扑没有 Nginx**，所以没有证明 gRPC 的 Nginx/TLS fragment 重建、`nginx -t`/reload 或该入口的数据面。早前最小 root 的 `lstat root/usr` 失败是运行树不完整的夹具问题，事务已回滚，不改记为产品缺陷或成功 apply。见 [4 帧 PTY](evidence/round129-20261216/pty-grpc/capture-records.json)、[脱敏运行配置](evidence/round129-20261216/grpc/grpc-config-after.sanitized.json) 与 [客户端检查](evidence/round129-20261216/grpc/grpc-client-doctor-final.json)。
- **Reality shortId：真实自动添加和新链接探测通过，新增 ID 已全部清理。** 先由一次真实 core 调用追加 ID，再由菜单完成 dry-run、确认和第二次实际追加；结果页显示 3 个 ID，并显示 core 的 `ok: vless+reality handshake+request through 127.0.0.1:8443`。采集器在后续可选的列表返回导航中超时，未写出原始清单；目标结果帧完整，归档清单由原始文件重建且不虚构采集时间，因此不记为“全程干净退出”。随后两次真实 `--short-id-remove` 只删除本轮新增的两个 ID，每次删除后的客户端探测均为 ok。最终仅保留原 1 个 ID，配置精确恢复 SHA `49cb9b46…d64d`，metadata 匹配，Xray active。**菜单内选中移除与私钥轮换仍为 CLI-only**，不能因本轮清理使用了 CLI 就宣称这两个菜单流程已完成。见 [菜单结果](evidence/round129-20261216/pty-reality/rendered/04-auto-add-result.render.txt) 与 [清理/恢复事实](evidence/round129-20261216/reality/cleanup-facts.json)。
- **陈旧锁：活进程持有时拒绝删除，UI 不提供 stale-lock 入口。** 独立进程对陈旧时间戳的锁文件持有真实 flock 后，`--fix-lock` dry-run 返回“锁被持有”，实际修复在获取同一更新互斥锁时以 rc=1 失败；PTY 预览只有“1 项未解决”和诊断/返回，没有 `L Remove stale update lock`。两次尝试后锁文件和持有者均存在。取证结束后才停止持有者，未再把该文件记作已作为 stale 删除。Round127 的“未持锁陈旧文件真实删除”继续有效。见 [持锁预览](evidence/round129-20261216/lock/rendered/01-held-preview.render.txt)、[dry-run JSON](evidence/round129-20261216/lock/dryrun.json) 与 [状态说明](evidence/round129-20261216/lock/state.json)。

本轮新增 **14 帧英文 80×24 真实 PTY**（轮转 5、gRPC 4、Reality 4、持锁预览 1），不是 18 屏重拍，也不是六语矩阵。直接查看 PNG 后记录两处下一轮文案打磨：Reality 成功页的通用“结果本身不证明连接”与同屏成功探测需要明确分层；gRPC 结果页“Configuration committed”作为状态标题和勾选项重复。二者本轮只登记，未以临时改文案替代证据。最近一次完整契约屏基线仍是 **Round122 / r122a / `8b3505c42`**，它不自动等价于当前产品 SHA `aa8aa7c90` 的最终视觉验收。完整六语 × 全任务/确认/结果/错误 × 40/80/120 列 × 24/40 行、最终 SHA 的 18 屏重验、颜色/字形/原生 RTL/物理终端和 owner 签收仍未完成。

证据：[Round129 覆盖账本](menu-coverage-round129.json)、[SHA256SUMS](evidence/round129-20261216/SHA256SUMS)、[基线 CI 快照](evidence/round129-20261216/ci/reporting-base-6b7ea26bb.json)。整体继续 **NO_GO / OPEN**，Goal 保持 active；未合并 main、打 tag、正式发布或操作生产 VPS。

---

# Round125–128 增量：日志轮转、gRPC、陈旧锁与 Reality shortId

在 Round124 基础上继续关闭普通用户可达的流程断端，最终 catalog **1,474**。各候选 r125a/r126a/r127a/r128a 均通过当时的全量 `go test ./...`、vet、CLI/deploy/xraycfg race、目录校验和构建；新增 core 诊断按既有精确字面量分类纳入用户消息清单，完整扫描在干净 Git worktree 通过。

- **日志轮转**：`5 → T → 6` 增加启用/禁用受管轮转，默认否确认，复用 `xray logs rotate enable|disable`。明确区分“配置已写入/验证”和“timer 已启用”，禁用不删除归档、不停 timer。隔离容器缺少 logrotate/timer，因此真实 PTY 只证明默认取消和“缺少 logrotate”失败帮助；成功启用/禁用仍只有 core/菜单测试，**真实成功未验证**。
- **gRPC 服务名**：单一 grpc 传输的编辑页新增 `gRPC service name`，core 在 Generate/EditRuntime 两处校验 1–128 个 ASCII 字母数字及 `._-`。真实一次性 gRPC root 中，非法值本地拒绝，`team.grpc-v1` 进入 dry-run 确认页，取消后配置 SHA 不变；**未执行成功 apply，也未证明编辑后的 Nginx 重建或客户端数据面**。
- **陈旧更新锁**：修复预览只对明确的 stale Remaining 显示 `L`，held 锁不提供删除入口。确认页披露该操作会执行同一套安全修复并额外使用 `--fix-lock`，不是“只删一个文件”。真实隔离 root 中默认否保留旧锁；确认后完成 13 项记录动作、无剩余修复检查，锁路径消失。**被其他进程持有的锁未做真实删除测试**。
- **Reality shortId**：普通 Reality 节点的编辑页新增管理入口，balance 拓扑保持仅 SNI 编辑。真实列表只显示 accepted ID，不显示完整分享 URI、UUID 或私钥；自动添加可进入真实 dry-run 预览并默认取消。**实际自动添加未执行，选中移除和私钥轮换仍为 CLI-only**，不能把该缺口整体标为关闭。

证据：[轮转失败/取消帧](evidence/round124-20261215/pty-rotate/capture-records.json)、[gRPC dry-run/取消帧](evidence/round124-20261215/pty-grpc/capture-records.json)、[陈旧锁修复帧](evidence/round124-20261215/pty-lock/capture-records.json)、[Reality shortId 帧](evidence/round124-20261215/pty-reality/capture-records.json)，以及 [Round128 覆盖账本](menu-coverage-round128.json)。CI 方面，`aa8aa7c90` 的 catalog、parity、real-root、生产资格和隐私等成功，Test Install 为 **cancelled**；最新证据提交 `60f908afa` 的运行仍以最终快照为准，不宣称所有提交全绿。

整体仍 **NO_GO / OPEN**：上述事务的成功路径和客户端验证有限，且 owner 视觉、全六语全任务/结果矩阵、公共受信证书、Windows/mobile、原生 RTL、完整拓扑和 OPS/D2 等 Goal 阻断未消失。

---

# Round124 增量：更新源、日志清理与服务任务进入菜单

本轮关闭三项经独立审计确认的 CLI-only/流程断端，并修复复审发现的两个路由/安全问题。产品提交为 `bc586ede8` 与 `d34cb5ab2`，最终候选 **r124c** / `7df9293d…b13f`，catalog **1,435**。

- **更新源闭环**：更新菜单新增 `4 Configure update source`；未配置状态页另有 `C` 快捷入口。复用 `release.ValidateManifestURL` 与 `update configure`，确认页默认否，只保存来源而不下载/替换。真实 PTY 验证取消不写、确认后在一次性 `--root` 写入；完整 URL/token 在原始终端字节中出现 **0 次**。敏感输入在真实 TTY 关闭 ECHO，非 TTY 测试输入保持原行为，无法安全关闭回显时失败关闭；组件更新源同样受保护。
- **日志清理闭环**：`5 → T → 4` 接入 `xray logs clean --yes --json`，说明当前诊断丢失、不删轮转归档、保留句柄且不重启。真实确认后截断 2 个 Xray 日志、报告释放 5,751 字节、失败 0；两个 inode 不变、大小为 0，Xray 保持 active。partial/failed 与底层原因均有类型化结果，不再吞掉错误。
- **服务闭环**：`5 → S` 增加 `5 Reload service configuration` 与 `6 View recent service logs`，复用 `service reload/status` 和 `service logs --lines 100 --json`。journal 输出经过既有终端控制符/凭据脱敏和 UTF-8 安全截断，支持分页。真实 journal 返回 100 行并显示 8 页；隔离单元不支持 reload，systemctl 退出 3，菜单明确显示失败与 active 状态，**没有宣称 reload 成功**。
- **编号与界面修正**：新路由追加到旧序列之后，`5/7` 仍是服务状态，`5-all` 与分类页共用冻结的 1..13 旧编号；补主循环路由回归。截图审查发现未配置更新源页重复显示 Back，已删除正文重复行、增加单页渲染断言，并用 r124c 重拍全部 30 帧。

r124c 全量 `go test ./...`、`go vet ./...`、CLI/deploy/xraycfg race、catalog 与构建在隔离网络命名空间通过。`d34cb5ab2` 的 **8 条可见运行全部 success**（7 个工作流 + 额外 Privacy Guard）。`bc586ede8` 的 `ws_grpc_xhttp` Test Install 曾因 Ubuntu 26.04 访问 `packages.microsoft.com` 得到 **403** 而失败，`release-gate` 继承该矩阵结果；失败日志与原因保留，后续提交全绿，不把历史失败改写成通过。Windows 新增 ECHO 控制文件通过目标平台编译，但完整 Windows 构建仍被既有 `host/lock.go`、`acme` 的 Unix 系统调用阻断，不能宣称 Windows 全量通过。

**TLS 新端口数据面有新证据**：在一次性 TLS/WS Nginx 克隆中，真实 Xray 26.11.9 客户端经 Nginx/TLS/WS 请求 `example.com`，8443、新端口 **18446**、故障回滚后的 8443 均为 **HTTP 200 / 589 字节**，固定同一叶证书。注入 nginx reload 失败后，旧配置恢复且旧链路复测通过；Xray 配置 SHA 不变，临时容器和凭据已删除，r55/r34 未停未改。首次无效 PATH 注入曾使 18447 正常提交，已立即恢复并单独披露。**证书已于 2026-12-14 过期，系统 CA 不信任；这只证明固定叶证书与数据面，不证明公开可信 TLS，也不等于本轮已通过真实菜单驱动该端口变更。**

证据：[30 帧真实 PTY 清单](evidence/round124-20261215/pty/capture-records.json)（每帧含脱敏原始字节、VT 文本和 PNG）、[中文 40 列状态页](evidence/round124-20261215/pty/png/status-zh--23-update-status-missing-zh-40x24.png)、[日志清理结果](evidence/round124-20261215/pty/png/logs-services--35-logs-clean-result-en.png)、[reload 失败如实展示](evidence/round124-20261215/pty/png/logs-services--47-reload-result-en.png)、[TLS 摘要](evidence/round124-20261215/tls-nginx-newport/summary.json)、[CI 快照](evidence/round124-20261215/ci-d34cb5ab2.json) 与 [覆盖账本](menu-coverage-round124.json)。

真实变更结果帧以英文和中文 40 列窄屏为主；另完成 **六语 × 40/80 列的日志清理确认/默认取消矩阵（24 组流程、48 帧）**，但这不是六语全任务/全结果矩阵，波斯语 PNG 也不替代原生 RTL 终端验收。陈旧更新锁、日志轮转、gRPC service name、Reality shortId/私钥流程仍未关闭；owner 视觉签收、全 18 屏/全状态六语、公共受信 ACME、Windows/mobile、原生 RTL、完整拓扑与 OPS/D2 等 Goal 阻断继续存在。整体仍 **NO_GO / OPEN**，Goal 保持 active。

---

# Round123 增量：隔离 Nginx/TLS 端口变更与恢复

在不停止、不修改 `idleleo-r55-nginx` 的前提下，用同镜像和受管配置副本启动一次性 TLS/WS 容器，运行 r122a 真实菜单完成 `8443→18446` 预览/确认：Nginx 实际监听 18446，metadata 端口更新，Xray/Nginx active，但核心未返回客户端探测结论，因此只记为 **COMMITTED / 客户端未验证**。随后经真实菜单恢复 `18446→8443`，Nginx 与 metadata 端口回到 8443，Xray 配置 SHA 保持 `38211bee…a95b`。临时容器已删除，r55 持续运行。

这不是 18446 数据面通过、Nginx 失败回滚或公共可信证书证据；Round116 的同拓扑公共 HTTP 200/64 与受管叶子固定结果只作历史补充。详见 [TLS 增量记录](evidence/round123-20261215/tls-nginx-port/summary.json)。

另以 r123b 在真实 PTY 中运行临时 Go capture 测试，调用真实结果页模型生成 **36 个六语 × ok/partial/error × 40/80 列显示帧**。这是 typed-state 显示夹具，不经过 dispatch、不是真实事务；独立审查提出的法文 committed 歧义和中文孤行已修复并限定 CLOSED。r123b 全量 test/vet/race/catalog 1,414/build 通过。整体仍 **NO_GO / OPEN**，以下 Round122 主账本继续有效。

---

# 历史状态指针（Round122）

本轮将 **18/18 契约屏统一到同一真实候选 r122a / `8b3505c42`**，每屏均有脱敏 PTY、VT 文本和 PNG；18/18 artifact 尺寸与裸 catalog 键检查通过。独立文本审查为 **17 PASS / 1 PARTIAL / 0 FAIL**；唯一 PARTIAL 是公开脱敏把多个 `userNN` 合并成同一别名，并非已证实的产品重名。改为按原编号稳定映射不同别名后，限定复核 **CLOSED（仅证据可辨识性）**。这不是 owner 视觉签收，也不是颜色、字形、物理终端或全流程 PASS。

产品修复集中在已证实的交互缺陷：波斯语/阿拉伯语等 Unicode 十进制数字可用于菜单与端口，且规范化后的 ASCII 值会继续传给 core；普通 `0` 保持取消，用户名等自由文本可用 `\0` 输入字面值 `0`；非法确认局部重试，空回车仍为默认否；结果页空行不再吞没结果，`B` 上下文动作不再被返回键吞掉；未知/错误/歧义 Nginx 拓扑在 dry-run 前阻断，只有明确 known / not-applicable 才分别按 Nginx / direct 处理。新增 2 条六语词条，catalog **1,413**。

另完成 **48/48** 六语任务帧（users/add-user/remove-preview/port-preview × 六语 × 40/80 列），均停在输入或预览，`writeConfirmed=false`；独立文本审查 NONE。波斯语 `۰` 返回另有真实 PTY 输入记录。真实事务在一次性容器完成：Reality `8443→18445` 成功且产品客户端探测通过，随后恢复 8443 与配置 SHA；REJECT 失败回滚并删除规则；none/ws `18088→18087` 为已提交但客户端未验证的 partial，最终停在 18087。故障/relay 屏使用临时服务停止或 `/tmp` 元数据夹具并恢复。

r122a 全量 `go test ./...`、`go vet ./...`、CLI/deploy/xraycfg race、catalog 与构建通过，SHA-256 `bc7c3141…b405d`；产品提交 `8b3505c42` 与最终证据 HEAD `3c7f17ea3` 均取得 **8/8 可见运行成功**（七个主工作流及一次额外 Privacy Guard）。补充取消矩阵仅 **9/12**，ru-80 与 ko 两档未完成，已明确标为 PARTIAL。整体仍 **NO_GO / OPEN**：owner 视觉、六语 × 全 18 屏/全结果/全尺寸、原生 RTL、Windows/手机、公共 ACME、Nginx/TLS 变更回滚、全拓扑与客户端矩阵、secondary/迁移/旧会话、在线 Actions、D2 与 OPS 未关闭。详见 [Round122 屏幕矩阵](design-screen-matrix-round122.json)、[覆盖账本](menu-coverage-round122.json) 与 [证据目录](evidence/round122-20261215/)。

---

# 历史状态指针（Round121）

本轮首次在**同一产品主线的紧邻候选**上完成 18/18 契约屏真实 PTY 采集、VT 文本与 PNG：14 屏为 r121a/`37861c9f1`，home-fault、home-relay、maintenance、result-error 经独立文本初审后由 r121b/`340d91953` 重拍。独立审查初始 **14 PASS / 4 PARTIAL / 0 FAIL**；四项分别为 `None + ws`、歧义 `[x]`、中文错误建议孤行、维护编号间距，限定复查均 **CLOSED**。这不是六语、颜色/字形、物理终端或 owner 验收。

真实业务采集限于一次性容器：完成用户添加/删除/取消、Reality 端口成功与拒绝回滚、none/ws partial；配置恢复到原 SHA，iptables 故障规则删除。另修复选中对象文字化、状态页返回诊断组、40 列返回/帮助/语言短标签、未知服务诊断建议、日志原始 `lstat` 移入详情、数字编号折行间距。catalog **1,411**，r121a/r121b 全量 test/vet/race/catalog/build 通过；`37861c9f1` **8/8 CI**，`340d91953` 的 CI 以最终快照为准。

整体仍 **NO_GO / OPEN**：18 屏尚未全部绑定同一最终 SHA，六语全状态、ANSI/字形独立终审、owner 接受、公共 ACME/Nginx 变更、全拓扑/客户端、secondary/迁移/旧会话、原生终端、在线 Actions 与 OPS 未关闭。详见 [屏幕矩阵](design-screen-matrix-round121.json) 与 [Round121 覆盖账本](menu-coverage-round121.json)。

---

# 历史状态指针（Round120）

本轮继续收敛“结果页显示的键必须有效、切语后整页必须一致”：端口失败页 `D/d` 均可执行；端口 typed report 与证书续期结果在详情页切语返回后按新语言重建；日志跟随停止页支持 `?/L`，并保持单一异步输入 reader。OPS 告警和 drift 复用已有状态译文；备份锁、Bash 安装归属与 doctor 固定风险说明在去掉真实 `operation_failed` 外壳后精确映射，未知复合诊断不猜测翻译。

新增 5 条六语词条，catalog **1,407**。独立复审发现“非 JSON stderr 详情丢失”和两处包装不命中，均已修复并获限定 **CLOSED**。r120c 全量 test/vet/CLI+deploy+xraycfg race/catalog/build 通过，SHA-256 `c2bf1df2…60e50c`，产品提交 `00931593c`。真实 OPS 中文→English 80 列及英文 40 列 PTY 均完成，连续返回 **rc=0**；另在复制沙箱的缺失日志路径验证“跟随失败停止页 → L → English → 返回”并 **rc=0**。原三用户 root 元数据 SHA 不变；图片由脱敏 PTY 重建，不是设计样例。

本轮没有证明证书续期/端口详情的全部真实 PTY 路径，也没有关闭六语全 18 屏、最终单 SHA 重拍、owner 视觉、签名更新、全拓扑、公共 ACME、原生终端、在线 Actions 或 OPS。`efeec0661` 已有 8/8 CI；`00931593c` 已取得 **8/8 可见 CI 成功**，快照见 `evidence/round120-20261215/ci-00931593c.json`。整体仍 **NO_GO / OPEN**。详见 [Round120 覆盖账本](menu-coverage-round120.json)。

---

# 历史状态指针（Round119）

只读分页结果与端口结果改用统一导航页脚：宽屏保留 `0/?/L`，≤60 列使用紧凑 `0 · ? · L`，多页另列 `N/P`；运行状态页接入可重建的只读循环，切语会更新正文。新增六语页脚、语言/帮助键和状态重建测试，r119b 全量门禁通过，SHA-256 `958c1202…7c7c`，产品提交 `efeec0661`，**8/8 CI 成功**。

真实 PTY 已保存英文状态页，但采集器少算父菜单层级，目标画面后的干净退出记为 `NOT_PROVEN_COLLECTOR_TIMEOUT_AFTER_TARGET_CAPTURE`，未发送业务写入。该轮不等于所有结果循环、真实端口六语或 owner 验收完成；详见 [Round119 覆盖账本](menu-coverage-round119.json)。

---

# 历史状态指针（Round118）

组件预检中两条稳定的英文说明已完成六语映射：服务未启动/未替换与激活后真实客户端检查；`idleleo update xray`、`idleleo doctor --deep` 保留，未知未来诊断不做猜测翻译。catalog **1,402**，r118a 全量 test/vet/race/catalog/build 通过，SHA-256 `d0f0e77a…ac0b`，产品提交 `244ec6cd8`。

本轮没有执行真实签名 manifest 的完整组件更新，也没有关闭全部动态消息、六语全屏、owner 视觉或拓扑/OPS 缺口；整体仍 **NO_GO / OPEN**。最终证据 HEAD 的 CI 以最新快照为准。

---

# 历史状态指针（Round117）

未选用户对象时按 S/C/U/R，现在会在重绘后的用户页持续显示本地化“先选择用户编号”，有效选择或翻页后清除；六语 × 四动作 24 组测试通过，无分享/UUID/删除误进入。新增六语 × 成功/部分/回滚 18 组真实分页模型 40×24 测试，全部通过。中文 80×24 真实 PTY 已取证，未发送删除确认，三用户配置 SHA 不变。

r117a 全量 test/vet/race/catalog 与构建通过，SHA-256 `c9e79ce9…08442`，产品提交 `0e8f444ab`。这不等于全部结果真实 PTY、18 屏终审或 owner 接受；整体仍 **NO_GO / OPEN**。详见 [覆盖账本](menu-coverage-round117.json)。

---

# 历史状态指针（Round116 客户端链补充）

在 `r114-port-pty` 一次性 Reality 容器中，真实主用户分享 URI 经现有 `clientprobe.ParseShareURI/Probe` 启动 Xray 客户端，请求公共 HTTP origin 得到 **200 / 64 字节**，服务端访问日志确认经 `VLESS-Reality-in -> direct`。现有 `idleleo-r55-nginx` 的 **Nginx TLS 8443 → Xray WS 10000** 分享 URI 也在固定受管叶子证书后得到公共 HTTP 200/64 字节；该证书是已过期的自签 `node.local`，不证明公共 CA/有效期/ACME。菜单普通用户 QR 经 zbar 解码，与同一 root 新导出的 CLI URI 完全一致；公开 QR 模块已移除且不可解码。**回环 origin 仍超时，不能称全拓扑数据面通过；手机扫码 App、多用户/多 inbound、Nginx 端口变更/回滚与公共受信证书未实测。** 详见 [Reality 客户端链](evidence/round116-20261215/client-chain.json) 与 [TLS/WS 补充](evidence/round116-20261215/tls-ws-chain.json)。

产品候选仍为 `8701de07b/r115f`；`8701de07b` 与证据提交 `a5d684cb7` 均为 8/8 可见 CI 成功。整体继续 **NO_GO / OPEN**。

---

# 历史状态指针（Round115）

Round115 修复 Nginx worker 代际检测只查主线程 children 的竞态（确定性 RED/GREEN、deploy/race 与全量门禁通过）；修复 ASCII 切语后任务页变 `?` 及可能持久化语言的问题；用户结果裸 `COMMITTED` 移入执行详情，add/remove 显示 `Reality · 8443`，维护父项收敛为“更新”且子页保留状态/检查/应用。新增 5 条六语稳定消息，catalog **1,400**。

10 个真实 PTY 画面通过结构校验，4 项限定独立视觉复查 CLOSED；真实 doctor 六语无入站消息验证。最终 r115f SHA-256 `6b9c5d3a…f47`，`8701de07b` **8/8 可见 CI 成功**。整体仍 **NO_GO / OPEN**：六语全 18 屏/全状态、结果 40×24、统一结果导航、真实客户端与 Nginx/TLS 数据面、secondary/session/原生终端/在线 Actions/OPS 等未关闭，owner 未签收。详见 [Round115 报告](report-round115-20261214.md)。

---

# 历史状态指针（Round114）

Round114 已完成 18 个契约屏真实采集与正确 40 列渲染：17 屏为 r113h，users 为 r114b；结构/PNG 尺寸 18/18。独立初审 15 PASS / 3 PARTIAL / 0 FAIL，40 列证据与 users 对象指向经限定复查 CLOSED。六语五类页面 180/180（175 原始通过 + 5 个 40×40 用户页由 r114b 替代重拍），r114b 全量门禁与 1,395 catalog 通过。真实 Reality 成功/失败回滚、none/ws partial、三用户和隔离恢复均有证据。

整体仍 **NO_GO / OPEN**：这不是六语 × 全部 18 屏、全结果状态或 owner 签收；真实客户端/全拓扑、secondary/session/RTL/Windows/在线翻译/OPS 等继续未关闭。详见 [Round114 报告](report-round114-20261214.md) 与 [真实截图联系表](evidence/round114-20261214/index.html)。

---

# 历史状态指针（Round113）

Round113 产品提交 `caea579b3`，r113h SHA-256 `1f16f556…b0a1`。本轮修复端口链接页一闪而过、用户分页与屏外选择、用户失败原因/诊断入口、`L` 键 IA 冲突、Reality 失败动作顺序、维护失败误标和 7 条中文韩文污染；独立复审发现的“1 显示重试却执行诊断”与多行根因丢失也已修复并有逐键/多行测试。真实 PTY 验证了三用户列表、31 用户翻页清选、链接停留/返回/取消和重复邮箱失败，隔离配置未变，r34 配置与 Xray 未变。

r113h 全量 test/vet、CLI+deploy+xraycfg race、1,394 catalog 与构建通过；真实中文 doctor 动态备份计数已验证。另更正 Round112 users 实际为 31 用户只读夹具及旧哈希不一致。详见 [Round113 报告](report-round113-20261214.md)。

---

# 历史状态指针（Round112）

产品修复提交 `ba7ebcae8`，r112c SHA-256 `23ece816…aa28dc`。18 个契约屏均取得真实 PTY 证据：Reality 成功/失败回滚、none/ws partial、用户增删和取消均在隔离 root/容器执行，并逐屏记录来源。独立视觉初审 **15 PASS / 3 PARTIAL / 0 FAIL**；用户动作常显、端口安全层命名和维护组文案三项已修正重拍，限定复查均 **CLOSED**，但不是 owner 接受。

另修复非 loopback ws 端口编辑丢失既有监听授权的问题：端口-only 改动保留原绑定，显式新暴露仍需确认；RED/GREEN、真实菜单和全量门禁通过。r112c 全量 test/vet、CLI+deploy+xraycfg race、1,380 catalog 通过。整体仍 **NO_GO / OPEN**：最终单 SHA 18 屏、六语全状态、真实客户端、Nginx/TLS 全拓扑、secondary/session/RTL/Windows/在线翻译/OPS 未关闭。详见 [Round112 报告](report-round112-20261214.md)。

---

# 历史状态指针（Round111）

产品提交 `eef73adba`，最终候选 r111f SHA-256 `d48efeff…0d8a51`。本轮完成六语 × 六尺寸的首页 36 帧与五类任务 180 帧结构矩阵，并在最终候选重拍用户/删除 72 帧、长名称 18 帧和混合长度 25 个有效画面。新增用户提交后可直接分享；备份创建后可直接校验同一归档；分享主机拒绝 URL/端口/非法 DNS 标签；长用户名完整折行且逐页测量；通用结果页双提示已修复。

r111f 全量 Go test/vet、CLI+deploy race、1,379 catalog 与构建通过；`eef73adba` 远端 8/8 CI 成功。真实隔离 root 完成新增→分享和备份创建→校验，r34 主配置与 Xray 未变。整体仍 **NO_GO / OPEN**：最终 18 屏重拍与 owner 接受、六语全状态、真实客户端/拓扑、secondary/session/RTL/Windows/在线翻译/OPS 等未关闭。详见 [Round111 报告](report-round111-20261214.md)。

---

# 历史状态指针（Round110）

产品提交 `d26dd4132`。首页 80/120 列恢复双列事实编组，40 列保持紧凑；分享主机输入显示用户/节点，并支持本会话已确认地址的空值复用，不把 Reality SNI 当拨号地址。r110b 全量 Go test/vet、CLI+deploy race、1,377 catalog 与构建通过；8 组首页和真实分享会话 PTY 已归档。

本轮再次排除了旧 PTY 模块导致的候选误绑定，旧帧标为无效；r34 配置 SHA 未变。整体仍 **NO_GO / OPEN**：六语全尺寸/全状态、18 屏终审与 owner 接受、TLS 主机推导、多对象分享、secondary/topology/session/native/online/OPS 等未关闭。详见 [Round110 报告](report-round110-20261214.md)。

---

# 历史状态指针（Round109）

最终产品提交 `69e2f86eb`。本轮增加已验证回滚后的直接诊断动作、端口非法值局部重试与可停留取消页、大用户名单真实高度分页；全量 Go test/vet、CLI+deploy race、1,377 catalog 和 `r109f` 构建通过。

真实证据包括六语 × 40/80 共 12 组 REJECT 故障/回滚、六语 × 120×40 共 6 组、12 组添加用户取消、zh/fr 诊断导航、30 用户隔离 root 的全局编号/删除目标验证，以及受控 Ed25519 manifest 更新检查/应用/取消/幂等/降级拒绝/健康失败回滚 15/15。r34 配置 SHA 精确恢复，无残留 REJECT 或临时用户 root。

**候选绑定再次纠正：第一轮端口驱动误导入 r107 模块并执行旧 r107a，已排除出通过矩阵；取消帧属于 r109a，故障帧属于 r109c/r109d，不能倒填为最终 r109f。** 最终 SHA CI 以 `evidence/round109-20261214/ci/` 为准；外部 apt 403 失败与重跑记录保留。

整体仍 **NO_GO / OPEN**：六语全尺寸/全状态矩阵、最终帧复审、owner 接受、通用结果分页/分享主机/首页双列，以及 secondary/topology/session/RTL/Windows/mobile/在线翻译/D2/OPS 未关闭。详见 [Round109 报告](report-round109-20261214.md)。

---

# 历史状态指针（Round107）

产品提交 `a69c9a5b8`/`21d790129`，r107b/c 完成 **18/18 契约屏真实 PTY 采集与 PNG/VT 重建**，并修正首页、页脚、relay、用户、删除预览、维护和错误页层级。r108a 增加法文等窄屏端口预览紧凑文案。18/18 仅指采集齐全，不是设计签收；详见 [Round107 报告](report-round107-20261214.md)。

---

# 历史状态指针（Round105，已被 Round107 更正）

Round105 曾报告 r104c 重拍 14/18，但后续发现实际 PTY 执行旧 r81e，故该“最新候选”结论无效，仅保留为历史记录。详见 [Round105 报告](report-round105-20261214.md)。

---

# 历史状态指针（2026-12-14，Round100）

六语首页真实 PTY 矩阵完成：zh/en/fr/fa/ru/ko × 40/80/120 共 18 组，全部干净退出并通过行宽、24 行高度、提示符和裸词条检查。r34 真实配置 SHA 未变。该证据只覆盖健康/已安装/Nginx N/A 首页，不代表 18 个设计屏或异常状态全部通过。

其余设计屏的最新 SHA 重拍、owner 视觉签收、40 行/NO_COLOR/ASCII/原生终端、其他原始报告、secondary、全拓扑、旧会话、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round100 报告](report-round100-20261214.md)。

---

# 历史状态指针（2026-12-14，Round99）

健康首页的协议/端口、用户/证书已改为短标签并在宽度允许时同行显示；r34 真实中文 80/40 列均为三行状态摘要，配置 SHA 未变。六语 40/80 真实首页模型均通过宽度与 24 行高度测试。最终产品提交 `342cb7767`，r99b 全量 Go 门禁和 1,347 catalog 通过。

这只是首页密度的局部改进，不是 18 屏整体签收：版本位置、列对齐、留白仍有差异，六语真实首页 PTY、最新 SHA 全量 18 屏和 owner 验收未完成。`f38a113fe` 的 `rill-qualification` 出现旧 Bash candidate-guard 5 秒超时，最终 SHA CI 以证据快照为准。整体 **NO_GO / OPEN**。详见 [Round99 报告](report-round99-20261214.md)。

---

# 历史状态指针（2026-12-14，Round98）

流量采样与主机测速已改为结构化、可返回/分页的结果页：流量按入站区分累计总量与最后区间速率，计数器重置、缺失速率和坏报告不再被误读；测速默认取消、失败不显示伪速度，并明确“主机下载不代表 Xray 客户端吞吐或延迟”。修复了法语窄屏结束标点被推到行首的问题。`r98c` 全量 Go test/vet、CLI+deploy race、1,347 catalog 和构建通过。

六种语言的真实首页→流量→结果→返回 PTY 均干净退出；真实 Xray StatsService 沙箱产生累计计数，r34 真实“统计未配置”失败页前后配置 SHA 不变。真实 Cloudflare 菜单测速成功（最终帧 39.34 Mbps）并干净退出。独立审查首轮问题已修复，第二轮静态复核 NONE；这不是全菜单或 Goal 签字。

未在 r34/r55 修改统计设置，未验证 Xray 客户端吞吐；测速六语只有单元渲染。18 屏 owner、最新 SHA 全量重拍、其他原始报告、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round98 报告](report-round98-20261214.md)。

---

# 历史状态指针（2026-12-14，Round97）

Xray 卸载已改为类型化结果页，显示实际移除条目、服务状态和配置保留标志；有警告时明确“不是已验证的完整卸载”，未知主机细节不进入摘要。core 不再静默忽略 Xray 与 purge 清理失败，普通 CLI 也会输出 warnings。六语取消/共享 core 沙箱卸载测试通过，zh/fr/en 三组真实 core PTY rc=0 且配置保留断言通过；没有对真实节点执行卸载。

`r97c` 通过全仓 test/vet、CLI+deploy race 和 1,342 catalog；`fef5de325` 8/8 CI 成功，最终文案提交 `1b5ed87f5` 以快照为准。独立审查推动修复了部分删除假成功、IP 泄漏、context、purge 和 CLI warnings，但最终复核未给全 CLOSED 签字，已如实记录。

其他报告、完整六语 PTY、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round97 报告](report-round97-20261214.md)。

---

# 历史状态指针（2026-12-14，Round96）

Fail2ban 安装/卸载已改为类型校验的数量摘要、保留文件与重启状态；损坏的成功 JSON 不再显示成功，路径/raw 不再进入这两个结果页。独立审查的 5 个 MINOR 和额外 sshd TrustHint 状态问题均已修复。PTY 审计还发现卸载任务实际未注册，已追加到 `3 → F → 6` 并补六语标签，旧数字位置不变。

最终候选 `r96c` 通过全仓 test/vet、CLI+deploy race 和 1,330 catalog。真实 r34 已从 `3 → F → 6` 到达卸载确认页并取消，未删除文件，Xray 配置未变；**没有执行真实安装/卸载**。组件 PTY 覆盖安装、卸载和损坏报告，明确不是真实事务；法语 40 列退出超时未记为干净退出。

其他报告、完整六语矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round96 报告](report-round96-20261214.md)。

---

# 历史状态指针（2026-12-13，Round95）

TCP 优化已从原始命令输出改为“计划 → 风险确认 → 结果/恢复”的统一流程：预览只显示 BBR/fq 两项受管值，冲突、第三方文件和不支持能力会阻断 Apply；结果区分成功、无需变更、drift、权限和恢复未验证，长页支持 40 列分页。独立审查发现的“日志后权限错误误导”和“文件已恢复后回滚重试误判 drift”均已修复并复核 CLOSED。

最终候选 `ce03115c…5ee5a8` 通过全仓 test/vet、CLI+TCP race、1,318 catalog；`082f6794c` 的 7/7 PR + push Privacy Guard 成功。真实 `.223` 菜单任务 PTY 完成 `fq_codel/cubic → fq/bbr → fq_codel/cubic`，托管文件与日志清理；OPS-18 临时 Azure VM 也完成真实 CLI/core 应用与回滚。六语只读预览已实拍，但真实写入仅英语且不是首页连续导航；未验证真实故障注入和 Xray 数据面收益。

其他报告、完整六语/尺寸矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和正式 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round95 报告](report-round95-20261213.md)。

---

# 历史状态指针（2026-12-13，Round94）

常用用户增删/UUID 与服务操作不要求填写 validator/systemd 路径；审计发现唯一保留这类自由输入的 `change-port` 是未注册的遗留死路由，已删除函数和主循环分支，并加防回归检查。全量 test/vet、CLI race 通过；真实添加用户流程到达确认页，未出现底层参数，真实配置 SHA 未变、未新增用户。

采集器在取消后的多层返回/退出等待中超时，故本轮**不宣称干净退出或完整取消 E2E**；非 TTY EOF rc2 符合既有契约。真实用户变更、备份对象选择、完整六语矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round94 报告](report-round94-20261213.md)。

---

# 历史状态指针（2026-12-13，Round93）

端口失败页已按真实阶段、回滚状态和冲突类型给出下一步，不再笼统建议换端口；reserved 不再覆盖真实 rollback/recovery，reserved/busy 优先于普通阶段建议，已验证回滚不再与“状态未知”文案矛盾。`r93c` 通过全仓 test/vet、CLI race、**1,292** catalog、137 源扫描及六语七组组件 PTY，独立审查 MAJOR/矛盾项复核关闭。

本轮没有进行新的真实端口故障注入或客户端数据面 E2E；PTY 是明确标注的 `ROLLED_BACK + 旧链接探测成功` 组件夹具，不是生产故障截图。真实 reserved/busy+recovery 组合、完整拓扑与六语矩阵、其他报告、18 屏 owner、secondary、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round93 报告](report-round93-20261213.md)。

---

# 历史状态指针（2026-12-13，Round92）

用户工作区已改为“先选对象再显示动作”：多用户未选时仅显示 A 添加和编号提示，选中后显示已选用户及 S/C/U/R；单用户仍自动选中，primary 保护与原事务入口不变。独立审查发现的大写快捷键失效已修复，并补齐非交互渲染、弱断言和波斯语问题。`r92c` 通过全仓 test/vet、CLI race、**1,284** catalog、137 源扫描及真实单用户 + 隔离多用户 zh/en/40 列 PTY，产品 `f38c850bc` 的 7/7 PR + push Privacy Guard 成功。真实配置 SHA 未变，测试副本已删除。

本轮没有实际执行分享、UUID 或删除；选中后目标绑定/刷新缩短的动态覆盖、完整六语矩阵、端口失败建议、其他报告、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round92 报告](report-round92-20261213.md)。

---

# 历史状态指针（2026-12-13，Round91）

`3 → G → 1` Guard 状态已结构化并接入 `2/R/D/0`，不再输出 evidence 路径和原始 warning。更关键的是，独立审查促使 core 修复了两类虚假结论：已有前置配置不可读不再误报“不适用”，decoy 域名不再由元数据冒充已核实；多个 `server_name`、陈旧/空元数据域名也已 fail-closed 或判 drift。`r91f` 通过全仓 test/vet、CLI race、**1,283** catalog、137 源扫描及六语七组真实 PTY（14 张最终图），审查问题全部 CLOSED。真实两节点均为 not-applicable，未做 Guard 变更。

视觉复核后的 N/A 摘要已去重、动作已缩短；用户对象选择和端口失败建议仍未关闭。active/drift/decoy 真实部署、其他报告、完整尺寸矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round91 报告](report-round91-20261213.md)。

---

# 历史状态指针（2026-12-13，Round90）

`3 → F → 4` Fail2ban 状态已接入独立只读页，修复了“任务函数存在但菜单漏注册 mode”的实际接线缺陷。页面显示安装状态、jail 数、当前/累计封禁和逐 jail 详情，支持 `2/R/D/0`，不展示 banned IP、raw 或路径；缺失/异常计数、部分 jail 查询失败、缺失/重复 Jail list 均 fail-closed，失败页不再展开原始 stderr。`r90d` 通过全仓 test/vet、CLI race、**1,267** catalog、137 源扫描及六语七组真实 PTY（14 张实际渲染图），产品 `b6312dd97` 的 7/7 PR + push Privacy Guard 全部成功；独立审查的 MAJOR/MINOR 均复核 CLOSED。

本轮没有执行 Fail2ban 安装、卸载、封禁或解封，真实两节点均为已安装、0 jail；有活跃 jail/封禁、guard 与其他报告、完整六语宽高矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 仍 OPEN。整体 **NO_GO / OPEN**。详见 [Round90 报告](report-round90-20261213.md)。

---

# 历史状态指针（2026-12-13，Round89）

`3 → G → 3` 阻断状态已与变更结果分离：只有 configured/applied 且无 drift 才显示正向状态；未配置、已配置未应用和 drift 分别表达，自定义域名/IP 只显示数量，国家、策略和 geo 详情有界展示。无效 JSON 缺少 `configured` 时 fail-closed，不再误报“未配置”。`r89a` 通过全仓 test/vet、CLI race、**1,259** catalog、137 源扫描及三组真实 PTY；真实节点为未配置/未应用且各有 2 条警告，未执行 apply/off。

Round85–89 的改进仍只是逐路由收敛，不是全菜单或 Goal 验收。真实阻断数据面、Fail2ban/guard 结果语义、TCP 写入、Rill active/stale、完整六语矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译与 OPS 继续 OPEN。整体 **NO_GO / OPEN**。详见 [Round89 报告](report-round89-20261213.md)。

---

# 历史状态指针（2026-12-13，Round88）

Round85–88 连续把四类原始报告改为结构化只读页：迁移审计、防火墙、TCP、Rill。它们复用现有 Go typed core，不显示状态文件路径、SHA、证书域名或原始警告；提供摘要、适用边界、详情/重查/诊断和返回。每轮均通过全仓 Go test/vet、CLI race、catalog 与真实 PTY。当前 catalog **1,245**，消息扫描 **137** 源；Round87 产品 `d7d1b729d` 7/7 PR CI 成功，Round88 `6629c8a67` 以自身 CI 快照为准。

这些不是全菜单完成：真实 iptables 托管规则、TCP 应用/回滚与 BBR、真实 active/stale Rill 尚未验证；block/guard/fail2ban 等只读结果版式仍需统一，完整六语宽高矩阵、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译、OPS 等继续 OPEN。整体 **NO_GO / OPEN**。

- [Round88 Rill](report-round88-20261213.md)
- [Round87 TCP](report-round87-20261213.md)
- [Round86 防火墙](report-round86-20261213.md)
- [Round85 迁移审计](report-round85-20261213.md)

---

# 历史状态指针（2026-12-13，Round85）

[Round85 报告](report-round85-20261213.md)已将 `6 → 4 → 3` 和未安装首页 `M` 的旧版迁移审计从原始 `verdict:`/`finding[...]` 输出改为结构化、六语、脱敏页面。结论、拓扑、阻断/修复/警告、自定义项、续期清单和权限修复数分层展示；详情只显示白名单稳定代码，`M` 仍进入受门禁的迁移阶梯。最终 `r85d` 通过全仓 test/vet、CLI race、**1,209** catalog、135 源消息扫描及六种语言七组真实 PTY；独立审查发现的未知状态、权限 code 与 topology 回显已修复并静态复核 CLOSED。`0cb1b3092` 的 7/7 PR CI 成功；最终 `63a03ab5a` 以其自身 CI 快照为准。

本轮只关闭 bridge audit 及共享结果键大小写这一具体缺口。其他原始报告、完整六语宽高矩阵、18 屏 owner 签收、真实旧版迁移、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 仍 OPEN。整体 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-13，Round84）

[Round84 报告](report-round84-20261213.md)已把 `6 → 4 → 2` 目录与权限修复从原始 `action/remaining` 输出改为结构化预览、本地化动作分类、显式确认执行和真实结果；复用既有 repair core、锁与写入门禁，不展开宿主路径。最终候选 `r84b` 通过全仓 test/vet/race、**1,187** catalog、134 源消息扫描，以及 Reality 中文/英文 80×24、Nginx 中文 40×24 真实 PTY。沙箱测试证明取消不改权限、确认后由 core 恢复目录模式；真实节点仅 dry-run。产品提交 `31dd8c63c` 的 7/7 PR CI 成功。

本轮只关闭 repair 预览/执行这一具体路由。其他原始报告、fr/fa/ru/ko 真实 PTY、18 屏 owner 签收、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 仍 OPEN。整体 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-13，Round83）

[Round83 报告](report-round83-20261213.md)已将 `1 → 1` 从 `authority`、`inbound[...]` 原始行改为结构化节点概览，并把 `1 → 3`／概览 `2` 接入监听对象与配置保留详情。摘要包含服务、配置一致性、对外端口、真实用户数和入站数量；详情区分内部监听与对外入口，Nginx 按 ownership 显示不适用或真实状态。Reality 中文/英文 80×24、TLS+WS+Nginx 中文 40×24、直接配置详情真实 PTY 通过；全仓 test/vet、CLI race、**1,170** catalog 和 133 源消息扫描通过；最终产品 SHA `de8ba550b` 的 7 个 PR 检查全部成功。

本轮只关闭“节点查看/配置检查原始输出”这一具体缺口。fr/fa/ru/ko 本轮仅有单元与分页测试，`rill` 和其他维护/高级报告、六语真实 PTY 全矩阵、18 屏 owner 接受、secondary 安全加入、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 仍 OPEN。整体 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-13，Round82）

[Round82 报告](report-round82-20261213.md)已将 `5 → D → 1` 的运行状态改为复用 `status --json` 的结构化页面：角色、服务、配置一致性、drift/警告/告警计数、完整详情、R 重新检查和诊断入口。Reality 中文/英文 80×24 与 TLS+Nginx 中文 40×24 真实 PTY 通过；全仓 test/vet、CLI race、**1,158** catalog 和 132 源消息扫描通过。

---

# 历史状态指针（2026-12-13，Round81）

[Round81 报告](report-round81-20261213.md)记录三项实际交互修复：首页 `2` 直达用户对象工作区；删除预览补齐“用户管理 / 删除用户”、用户字段、确认移除和默认取消；结果页重复提示符及用户取消后的嵌套等待已消除。六语首页 **36/36** 真实 PTY 布局检查、六语删除预览 **12/12** 取消零写入、真实用户增删恢复，以及端口成功/失败回滚/业务未验证三类结果均有证据。catalog **1,150**，全仓 test/vet、CLI race、131 源消息扫描通过，`58dac19b1` **8/8 可见 CI success**。

最终 r81e 的 18/18 真实帧与提示符检查已齐，独立视觉为 17 PASS / 1 项静态硬件光标证据限制；这仍不是 18 屏 owner 签收。逐屏来源和视觉状态见 [Round81 矩阵](design-screen-matrix-round81.json)；secondary 安全身份同步/自动加入、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、其他任务页、D2-07/D2-13 与 OPS 仍 OPEN。整体 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-13，Round80）

[Round80 报告](report-round80-20261213.md)已补齐真实安装结果帧：结论、退出码、模式/服务/配置、Nginx 验证边界、警告、下一步和显式返回；取消后停留，balance 输入上下文纠正，稳定警告六语化。安装/用户/网络/端口结果接入按真实高度计算的 `N/P` 分页，最终 `02d038d47` 的法语 40 列两页经 VT100 视口复核，六语真实安装矩阵和全仓 test/vet/race、1,148 catalog、131 源消息扫描通过，三个产品 SHA 均核对 8/8 CI。

最终候选还通过 `REAL_CLIENT_PASS`：真实客户端经受管 Reality listener 到达 `http://example.com/`，HTTP 200、589 字节、标记匹配；未放宽 `finalrule`。这只适用于单 primary 一次性容器和公共 HTTP origin。**带初始 secondary 安装、安全身份同步、18 屏最终视觉/owner、其他任务真实 PTY 分页、原生 RTL/Windows/手机、全拓扑、旧会话、D2-07/D2-13 与 OPS 仍 OPEN。整体 NO_GO / OPEN。**

---

# 历史状态指针（2026-12-13，Round79）

[Round79 报告](report-round79-20261213.md)记录 primary 向导的一次真实菜单安装：在一次性容器生成全新配置，Xray/Nginx active/enabled、`matchesMetadata=true`、`drift=[]`、18443/9443 监听、reality upstream 正常。**安装后的真实客户端 HTTP 探测因回环 origin 超时失败，不能宣称数据面通过；安装结果页因采集器提前断开未留存。** Round80 已用受控公共 HTTP origin 取得单 primary 真实客户端通过，并补齐结果页；Round79 的失败历史不被改写。带初始 backend 安装和 secondary 自动加入仍 OPEN。

---

# 历史状态指针（2026-12-13，Round78）

[Round78 报告](report-round78-20261213.md)已接入 reality-balance **primary** 首次安装向导：`I → 3` 只询问端口、伪装 SNI 和可选初始 secondary `host:port`，UUID/Reality 密钥/shortId 由 core 自动生成，复用既有 `xray install` 事务。参数/取消测试、全仓 Go 门禁、**1,137** catalog 和真实 PTY 预览/取消通过，`01d57b26f` 的 CI 以最终读取为准。

**真实全新 primary 安装成功尚未由本轮向导验证**：一次性环境缺少完整 Nginx，未复制旧站点/证书冒充全新安装；secondary 兼容身份同步/自动加入仍 OPEN。整体继续 **NO_GO / OPEN**，18 屏视觉/owner、其他动态消息、在线翻译、全拓扑、Windows/原生 RTL/手机、旧会话、D2-07/D2-13 和 OPS 未关闭。

---

# 历史状态指针（2026-12-13，Round77）

[Round77 报告](report-round77-20261213.md)修正网络任务结果页信息架构：具体任务面包屑、独立失败结论与退出码、简明原因、按添加/删除/其他任务区分的下一步，以及单一返回行/提示符；预检原因不再嵌套“操作无法开始”。初版 `15f9149e2` 后，真实增删又发现确认参数顺序和成功重试文案问题；`3857edf02` 已修复并补六语回归。r77c 全仓 test/vet/cli race 与 **1,132** catalog 通过，真实中文 80×24、40×24、英文 80×24 PTY 通过，并在 r55 完成真实 ws 后端添加/删除及原 fragment、Xray 配置精确恢复。

这只关闭一类结果页的具体差距，**不是 18 屏整体视觉验收**。首次 balance 部署向导、其他页面/动态消息、在线翻译、完整尺寸矩阵、原生 RTL/Windows/手机、owner 接受、全拓扑、旧会话、D2-07/D2-13 和 OPS 继续 OPEN，整体仍 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-13，Round76）

[Round76 报告](report-round76-20261213.md)完成两项工作：一是将 Round75 两份原始 PTY 帧原样改名为 `.pty.log`，修复 `ad930f60c` 的 150 项生产 ANSI 风险误分类，`aa9ba72ca` 8/8 CI success；二是把 12 类稳定的 balance 预检/执行错误接入六语展示映射，未知诊断与非 balance 任务保持原文，catalog **1,125** 条。初版 `8566f0645` 8/8 可见运行成功；独立审查发现数字主机参数类型与 `%q` 转义缺口，最终 `97fa1913f` 修复并补回归，r76b 全仓 test/vet/cli race、catalog 和 131 源用户消息扫描通过，`97fa1913f` 8/8 可见 CI 运行 success。

真实新二进制在 r49 完成 zh/en/fr/fa/ru/ko 的 reality-primary 拒绝页及 zh/en 的错误上游 PTY；均未进入写入步骤，配置哈希、Xray active 和 8443 监听不变。六语截图是真实 PTY 重建，但不是最终 18 屏视觉签收，波斯语原生 RTL 仍未验收。首次 reality-balance 部署向导因缺少两端身份同步协议继续 OPEN，其他动态消息、在线翻译、视觉/owner、Windows 原生与全拓扑等也未关闭。整体仍 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-13，Round75）

[Round75 报告](report-round75-20261213.md)将 balance 结果页的 no-probe、reload-skipped 两条固定英文警告接入六语 catalog，未知诊断保持原文；catalog 1,113 条。六语完整结果渲染测试、全仓 test/vet/cli race、用户消息扫描通过，`83d4872bf` 8/8 CI success。真实 PTY 重拍因临时 root 夹具问题未进入添加流程，已明确记为 harness 失败，不冒充通过。

---

# 历史状态指针（2026-12-12，Round74）

[Round74 报告](report-round74-20261212.md)完成六语 × 80/40 配置编辑非法值重试与取消矩阵 12/12，配置/metadata 哈希不变，pyte 网格和 CJK 显示宽度检查通过；真实 SNI 当前值 dry-run 返回 no-change。修复 reality-balance 编辑页仍显示不支持传输/路径的问题，primary/secondary 现在只显示 SNI，真实 secondary PTY 与单元回归通过。`7f7d39eef` 的菜单修复通过全仓 test/vet、cli/deploy/nginx race 和 1,111 条 catalog 校验；其 parity stage 暴露日志取消测试竞态，后续 `b05faef2f` 增强阻塞读后的取消优先级、将测试改为确定性阻塞，并隔离 Nginx resolver 网络依赖，最终全仓 test/vet、deploy/cli race 通过。`2c0a98fcc` 证据提交 8/8 CI success，`b05faef2f` CI 以实时结果为准。干净 HEAD 的用户消息扫描为 131 源 PASS；本地旧 105 项是未跟踪重复副本噪音，但动态消息完整性仍不能据此全部关闭。

整体继续 **NO_GO / OPEN**：首次 balance 部署向导、完整最终视觉/owner 签收、Windows 原生构建、原生 RTL/手机、全拓扑、在线翻译、旧会话时序、D2-07/D2-13 和 OPS 未关闭。

---

# 历史状态指针（2026-12-12，Round73）

[Round73 报告](report-round73-20261212.md)取得 Windows 11 OpenSSH/ConPTY → WSL 的英/中/波斯语 80×24 与中文 40×24 首页会话；**Windows 原生 amd64 构建因既有 `syscall.Flock`、`syscall.Stat_t` 平台代码失败，原生 Windows 支持仍 OPEN**，WSL 结果不得冒充原生 Windows。`48a28068e` 的 8 个可见 CI 全部 success。18 屏独立目视为 7 PASS / 9 PARTIAL / 2 NOT_VIEWED，owner 未签收；在线翻译生成仍受 protected ref 限制。整体继续 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-12，Round72）

[Round72 报告](report-round72-20261212.md)记录真实双容器 reality-balance primary/secondary 正式安装、真实 Nginx/Xray/Reality 客户端轮询、secondary 停机/恢复、未知 SNI/明文隔离，以及菜单删除/重加后端。12/12、停机 8/8、恢复补测 6/6、菜单重加后 8/8 成功，两端均有实际 accepted TCP 计数。首次 primary 安装暴露的 Nginx same-build include 修复缺陷已修复，延迟激活与 pre-repair main/unit 事务快照经定向回归；`998ddaf85` 的 gofmt 失败由 `ab5620bdb` 修复，最终二进制 SHA-256 仍为 `c6880d26…d8d4`，全仓 test/vet/六包 race 通过。

[Round71 报告](report-round71-20261212.md)保留 Nginx stream 普通 TCP 计数后端仿真和菜单 add/受管主后端拒绝的边界；未把不完整的删除确认采集或零值 JSON 当作通过。

独立视觉 Round72 实际目视 11/18：7 PASS、4 PARTIAL、0 FAIL，7 张仍 NOT_VIEWED；owner 未签收。reality-balance 首次部署仍需正式 CLI，菜单常用 list/add/remove 已实测。原生 RTL、Windows/手机、全拓扑、在线翻译、旧会话时序、D2-07/D2-13 和 OPS 继续开放。**整体仍 NO_GO / OPEN。**

---

# 历史状态指针（2026-12-12，Round70）

[Round70 报告](report-round70-20261212.md)记录两项实质进展：波斯语证据图经 bbox-aware RTL 整形后完整可辨，独立复核仅限该图 CLOSED；真实 TLS/WS balance 添加 `127.0.0.2:10001` 后发现所有 loopback 均无法删除的问题，已修复为只保护受管 `127.0.0.1`，并通过菜单添加/删除、定向回归、全仓 test/vet/race 与原 fragment 哈希复核。

reality-balance primary/secondary 两后端轮询/SNI 隔离仍未验证；原生 RTL、Windows/手机、8 张图片独立目视、owner 接受、全拓扑、在线翻译、旧会话时序、D2-07/D2-13 和 OPS 继续开放。`2bd840bb0` 的 catalog allowlist 失败由 `8537cc8a6` 修复；F09 旧文案断言由 `27d94e4cc` 精确更新。**`27d94e4cc` 的 8 个可见 CI 全部 success，包括 production parity release qualification。整体仍 NO_GO / OPEN。**

---

# 历史状态指针（2026-12-12，Round69）

[Round69 详细报告](report-round69-20261212.md)与[截至 Round68 中文阶段验收报告](acceptance-report-round65-20261212.md)是当前入口。独立视觉复核 Round68 为 12 PASS / 5 PARTIAL / 1 FAIL；Round69 修复 relay `[x]`、用户对象选择提示、添加页重复名称标签和维护更新分组，五项 targeted 复核 CLOSED。remove-preview 因图片服务拦截未独立目视，保持 PARTIAL。

波斯语 FAIL 已定位到证据渲染器逐字符绘制、未做 shaping；逻辑文本完整，但**原生 RTL 和证据图视觉质量均未验收**。Round69 的 **18/18 原始 PTY 已全部统一为 r69 新拍**，机器宽度检查通过；整体独立终审和 owner 接受仍未完成。

`f8eb96449` / r69 的全仓 test、vet、关键包 race、1,111 条 catalog 校验和 8 个可见 CI 全部成功。真实用户增删及 Reality 80×24 端口成功页完成后，配置均精确恢复。reality-balance 两后端、全拓扑、在线翻译、旧会话时序、D2-07/D2-13 与 OPS 继续开放。

**整体仍 NO_GO / OPEN。**

---

# 历史状态指针（2026-12-12，Round68/67/66/65/64）

Round68 完成 r65 统一候选 17 屏重拍与同 SHA relay 复用、36 帧六语、EOF/SIGINT、非 TTY 和 TLS/WS balance 只读列表；`ed8c81673` 8 项 CI 成功。

Round67 修正证据字体与 add-user 绑定，13 份清单 2,347 项 SHA-256 一致；Round66 relay 真实安装 8/8、编辑与恢复后均取得预期后端内容。balance 完整 primary/secondary 两后端 E2E 未做。

Round65 修复长本地化标题在 40 列溢出，add/remove/UUID × 六语 18 个页面通过逐行宽度/滚动/文案测试，全仓 test/vet/race 通过。

[Round64 备份恢复](report-round64-20261212.md)在 none/ws 一次性容器真实完成“创建→验证→新增 `r64restore` 标记用户→dry-run→确认恢复”。恢复 `restored=2`，生成独立 pre-restore 归档；标记用户消失，只剩 `user-00001`，Xray active，配置 SHA-256 精确恢复 `6badccfd…84fb`。这只关闭该拓扑的一次成功往返，不覆盖失败/回滚、GeoData、Nginx/TLS、Reality、跨版本或 Bash/Go 对照。

`b15852c27` 的七条主 workflow 与 Privacy 全部 success；`35221fde1` 的 8 项可见 CI 也全部 success。这些是历史提交结论，不能覆盖 `af9b82d87` 的 Test Install 失败。

下方 Round63 保留旧会话 PARTIAL 时序与历史状态。

---

# 历史状态指针（2026-12-12，Round63）

[Round63 旧会话时序](report-round63-20261212.md)取得新的 PARTIAL 证据：真实删除 `r63session` 后，一个已收到 5,013,504 字节的长下载在约 39.2 秒（相对 COMMITTED）以 curl 18 异常关闭；重启同一旧 UUID 客户端后的新请求为 curl 52 / HTTP 000 / 0 bytes。由于删除前 I/O 采样未证明持续增长，也缺少内核 FIN/RST 时间线，仍不能宣称“立即强断所有旧会话”。配置恢复 `6badccfd…84fb`，Xray active。

Round61/62 的结果文案与 NO_COLOR 修复已提交；旧安全探针已更新为“NO_COLOR 允许清屏/光标归位，但禁止颜色及其他未支持 ANSI”，本地颜色回归 **101/0**，F23 六语 NO_COLOR 菜单/帮助断言通过。完整 CI 以最新提交为准。

**整体仍 NO_GO / OPEN。** 详见下方 Round62 及历史账本。

---

# 历史状态指针（2026-12-12，Round62）

当前入口为 [Round62 NO_COLOR 屏幕控制修复](report-round62-20261212.md)、[Round61 结果文案与尺寸补测](report-round61-20261212.md)、[Round60 六语 UUID/删除结果 80/40](report-round60-20261212.md)及 [Round59 六语主屏/用户流程](report-round59-20261212.md)。该历史阶段产品提交 `b3f71a502`，候选 `r62` SHA-256 `c9c96f22…bea4c`，catalog **1110**。

Round59 归档 36 个主屏/维护/语言帧和 30 个用户流程帧；独立复核确认网格层无超宽/超行，并指出添加结果的绿色 COMMITTED 可能误导。Round60 完成六语 × 80/40 的高级 UUID 暂存页和删除结果共 24 屏，每语/尺寸均真实添加并删除测试用户，配置精确恢复 `6badccfd…84fb`。

Round61 将用户事务首行改为“已提交；验证未完成”并使用 warning tone，保留 COMMITTED、配置提交与客户端/会话风险说明；完成 11 个用户结果帧及真实 partial/ok/error/恢复场景，全仓 test/vet/race 通过。其 NO_COLOR 画面暴露旧页追加残留，因此不作为最终布局通过证据。

Round62 将“颜色开关”和“屏幕控制”解耦：NO_COLOR 仍清屏但无 SGR，TERM=dumb/ASCII 继续零 ESC。4 个代表结果流重拍通过，首行不再残留上一页操作；修复前后转录均保留。Reality 与 none/ws 配置分别恢复 `49cb9b46…6d64d`、`6badccfd…84fb`，Xray active，临时 REJECT 已删除。

`ff67f4034` 的七条 PR workflow 全部 success；`a740f4000`/`b3f71a502` 的最新 CI 以 Actions 实时结果为准。

**整体仍 NO_GO / OPEN。** 目前只完成指定代表组合的 ASCII/NO_COLOR/高度补测，不是完整六语笛卡尔矩阵或统一最终 SHA 的 18 屏签收。原生 RTL、Windows/手机、owner 视觉接受、旧会话强断时序、Nginx/TLS 与 relay/balance/DNS/其他传输/更新/备份恢复/迁移全拓扑、剩余动态消息、在线翻译、D2-07/D2-13 和正式 OPS 重签继续开放。

---

# 历史状态指针（2026-12-12，Round57）

当前入口为 [Round57 18 屏证据矩阵与主屏补拍](report-round57-20261212.md)、[18 屏绑定矩阵](design-screen-matrix-round57.json)、[Round56 TLS 探针兼容修复](report-round56-20261212.md)、[Round55 Nginx/TLS 双端口](report-round55-20261212.md)、[Round54 UUID/删除结果修正](report-round54-20261212.md)、[Round53 result-partial 六语 × 40/80/120](report-round53-20261212.md)、[Round52 result-error 六语 × 40/80/120](report-round52-20261212.md)、[Round51 result-ok 六语 80/40 列](report-round51-20261212.md)及 [Round50 高级 UUID](report-round50-20261212.md)。最新产品提交 `a525eed22`，TLS 最终实测候选 `afce7dd5…da7d`，catalog **1110**。

Round50 为添加用户增加确认页 `A 高级选项：指定 UUID`，支持 32 位裸 UUID 规范化、暂存提示、再次进入留空恢复自动生成，并保证最终确认后才进入既有 Go 事务；真实添加预期 UUID 用户后通过菜单删除，配置精确恢复。独立只读代码复核无必须修复项，完整 test/vet/race/i18n 门禁通过。

Round51 在独立 Reality 副本真实完成 `8443→18445` 和 `8443↔18446` 往返迁移，取得 **24 份 result-ok**：六语 × 80/40 列 × 去程/回程；每份最终屏均有成功标题、端口和新端口客户端成功行。独立 doctor 经 `18445` 返回 HTTP 200、589 bytes、`REAL_CLIENT_PASS`。最终配置恢复 `49cb9b46…6d64d`、Xray active、监听 8443。这只代表 direct Reality/raw 拓扑，不代表 Nginx/TLS 或全部拓扑。

Round52 补齐 `result-error` 六语 × 40/80/120 列共 18 张结果屏，18/18 可见语义检查通过；其中 15 张为 `r50d` 新拍，zh/en/fr 40 列沿用 Round49 `c988c838…` 真实帧，已明确标注。每次故障注入后均恢复 `49cb9b46…6d64d`、Xray 8443 和空 OUTPUT 故障规则。

Round53 在 `none/ws` loopback 容器补齐 `result-partial` 六语 × 40/80/120 列共 18 张最终候选结果屏，18/18 可见语义检查通过；最终 Xray active、监听 `127.0.0.1:18128`，未将 COMMITTED 冒充业务成功。

Round54 修正高级 UUID 重入仍显示“自动生成”的矛盾，并把删除结果改为会话影响与列表核实专属指引；独立复核确认两项关闭。Round55 在真实 TLS/WS + Nginx 拓扑完成 `443→8443`，Xray 始终为 `127.0.0.1:10000`，双服务 active，OpenSSL 与真实 WS/TLS 客户端通过；菜单本身如实显示 partial。Round56 修复 TLS 客户端探针使用新版 Xray 已删除 `allowInsecure` 的问题，改为受管证书 SHA-256 固定，真实 TLS inbound 经 `18443` 获得 `REAL_CLIENT_PASS`，原 WS `10000` 回归通过。

Round57 已把 18 个契约 ID 全部绑定到实际存在的真实截图/转录，并用 `r56b` 重拍首页、窄屏、英文、ASCII、new/legacy/fault/relay、维护、语言和取消共 12 个核心画面；ASCII 转录无 ESC/非 ASCII 字节。不同候选与只读夹具均在矩阵中明确标注，因此这不是统一最终 SHA 的 18/18 签收。

`5b099625f`、`b62d4b117` 与 `a525eed22` 的七条 PR workflow 均全部 success；`a525eed22` 原始列表见 `evidence/round56-20261212/ci-runs.json`。

**整体仍 NO_GO / OPEN。** 三类端口结果页尚缺 ASCII/NO_COLOR、其他高度与原生 RTL；Nginx/TLS 仅覆盖单一 TLS/WS 拓扑，relay/balance、DNS/域名、其他传输、更新、备份恢复和迁移仍需最终候选复验。18 屏最终独立设计复核、前后对照与 owner 签收、旧用户会话断开、剩余动态消息、在线 Actions 翻译、Windows/手机、D2-07/D2-13 与正式 OPS 重签继续开放。CI 全绿不能替代这些产品验收。

---

# 历史状态指针（2026-12-12，Round44）

Round44 在独立 `none/ws` 容器取得中英文 80×24 `result-partial`，明确“已提交、未返回客户端探测结论”；Round43 取得真实回滚 `result-error`。Round40 曾完成 443→8443 direct Reality 成功迁移，Round42 实际删除 `r40-preview`。这些结论只适用于各自候选和范围，详见 [Round44 报告](report-round44-20261212.md)及 [Round43 报告](report-round43-20261212.md)。

---

# 历史状态指针（2026-12-12，Round37）

[Round37 日志任务报告](report-round37-20261212.md)、[菜单覆盖](menu-coverage-round37.json)及 [Round37 证据索引](evidence/round37-20261212/evidence-index.json)。日志快照改为最新 200 条、N/P 分页、R 刷新和六语反馈；follow 明确停止与 5 分钟上限；增加控制序列/凭据脱敏及大文件取消检查。`de27cfc83` 的 CI 以 `evidence/round37-20261212/ci-runs.json` 为准。

---

# 历史状态指针（2026-12-11，Round36）

[Round36 服务操作结果页报告](report-round36-20261211.md)、[菜单覆盖](menu-coverage-round36.json)及 [Round36 证据索引](evidence/round36-20261211/evidence-index.json)。服务状态改为 typed 页面；启停/重启明确对象与影响，取消可停留，执行后重新读取真实 active/inactive 状态，命令结束但状态不符时显示“未验证”。真实 PTY 验证 Xray 状态、取消和重启后 active；未主动制造停止 outage。

---

# 历史状态指针（2026-12-11，Round35）

当前入口为 [Round35 取消/输入与真实探针报告](report-round35-20261211.md)、[Round34 信息层级与诊断索引报告](report-round34-20261211.md)、[Round33 真实服务与恢复报告](report-round33-20261211.md)、[菜单覆盖](menu-coverage-round35.json)、[18 屏补充矩阵](design-screen-matrix-round35-supplement.json)、[子 Agent 记录](agent-handoffs-round35.md)及 [Round35 证据索引](evidence/round35-20261211/evidence-index.json)。产品 HEAD `fecb70a2b`，候选 `1538cb8c…`，catalog **1042**。

Round35 关闭备份取消停留、安装输入上下文/局部重试及固定 doctor 消息的一部分；新增 D→3 真实客户端/转发探测入口，区分通过、已尝试未通过和未运行，并修复 stderr 泄密与预检误标。默认 `finalrule` 下真实 VLESS/Reality 会话被私网/回环出站安全规则黑洞；临时最小测试放行后真实 HTTP 200/31 字节/marker 通过，配置已恢复。15 份 PTY、15 张重建 PNG、11 组可见语义检查、定向/全仓/race 与独立审查记录均保留。

**这仍不是 18 屏最终签收或完整业务复验。** 完整 18 屏独立/owner 接受、全量六语动态消息、在线 Actions 翻译、Windows/RTL/手机、最终候选 Nginx/TLS/relay/更新/恢复全拓扑、D2-07/D2-13、正式 OPS 重签仍未关闭。整体 Goal 继续 **NO_GO / OPEN**。

---

# 历史状态指针（2026-12-11，Round34）

Round34 将六语 40 列首页压缩为三行事实，去除用户页重复 Selected 和长限制，主用户 R 改为可停留阻止页；诊断改为失败优先分页索引、单项完整详情和限制帮助。最终 SHA 完成 45 份真实 PTY、45 张 VT100 重建 PNG，全仓 test/vet/race、56 项 i18n、965 catalog、127 源扫描、93 颜色和隐私检查通过，七个主 workflow、real-root acceptance 与 Privacy Guard 均 success。详见 [Round34 报告](report-round34-20261211.md)。

Round33 在真实 Xray active/stopped、443→8443 与 18443 冲突中确认并修复“未验证回滚仍诱导重试”，`cd955b6be` 另覆盖 UNKNOWN/空事务结果；其 PTY 中间候选 SHA 未能由留存产物证明，已如实标注。

---

# 历史状态指针（2026-12-11，Round32）

Round32 将首页 D、诊断组和端口结果页 D 接入结构化诊断摘要、全部检查、主动重跑与条件备份入口；`386aa3a3d` 及候选 `589aba61…` 的证据仍只代表空根目录失败/跳过场景，已由 Round33/34 的真实服务和索引化详情继续推进。详见 [Round32 报告](report-round32-20261211.md)。

---

# 历史状态指针（2026-12-11，Round31）

Round31 完成 doctor 参数错误、4 条稳定 UsageError、bridge 摘要边界及 doctor 人类报告首批 21 个检查消息、4 类建议、5 条限制的六语化；`aa943a223` 七项 workflow success，catalog 894。其 CLI 翻译不等于菜单结果页产品化，Round32 已修复该调用链缺口。8 张 Reality 节点截图仍绑定旧屏幕候选 `74404987…`。详见 [Round31 报告](report-round31-20261211.md)。

---

# 历史状态指针（2026-12-11，Round30）

当前验收入口为 [Round30 终端视觉降噪、窄屏可用性与真实状态补证](report-round30-20261211.md)、[Round30 菜单覆盖清单](menu-coverage-round30.json)、[Round30 18 屏证据矩阵](design-screen-matrix-round30.json)、[Round30 独立 QA 与修复闭环](visual-qa-round30.md)及[Round30 证据索引](evidence/round30-20261211/evidence-index.json)。产品提交 `62649fb18bf4c3c1122de3853707c8a4e76436f6` 的七项 GitHub Actions 均 success；证据提交为 `e37a0a588`。最终候选 `idleleo` SHA-256 `7440498762ab55a28009d625fb28ab564f9876f9e7b0fa35225e95a1ed4fb2a7`。

本轮去除强制背景与装饰横线、统一两列留白，补拍真实 Xray active/inactive、relay 和 TLS partial，并修复独立 QA 发现的 40 列用户页标题滚失。最终六语用户/删除语义 36/36、40 列用户标题 18/18，relay 真实安装及 HTTP 转发 8/8。**整体 Goal 仍 NO_GO / OPEN**：D2-07、D2-13、高级人类报告本地化、在线翻译、Windows Terminal/RTL/手机和负责人最新视觉签收未关闭；CI 全绿不替代产品验收。

---

# 历史状态指针（2026-12-10，Round28）

当前产品验收入口为 [Round28 终端信息架构、常用任务与六语续作](report-round28-20261210.md)、[Round28 菜单覆盖清单](menu-coverage-round28.json)、[18 屏证据矩阵](design-screen-matrix-round28.json)、[Round28 视觉复核](visual-review-round28.md)、[首轮独立视觉 QA](visual-qa-round28-independent.md)、[最终独立 QA：11 PASS / 5 PARTIAL / 2 REUSED](visual-qa-round28-final.md)及[证据索引](evidence/round28-20261210/evidence-index.json)。最后产品提交 `bdaaad207d17822d42c32c07abff28b96e91d047` 的 CI 结果以[最终证据索引](evidence/round28-20261210/evidence-index.json)为准；最终候选 `idleleo` SHA-256 为 `c06af69f360fc80e86d8cf1ef4ba13c42452df5a68ca9c8ec99d858448b90789`，全仓 Go 测试、vet、关键包 race、56 项 i18n 测试、850 条 catalog 与 126 源扫描通过。

Round28 已改善网络/证书/运行/维护任务分组，接入备份选择、防火墙默认端口、用户二维码、relay 编辑、block/balance、完整调度器状态与安装/移除等常用流程，并修复多用户选择引导和语言持久化提示。这些是阶段交付，**不等于整体 Goal 验收通过**。D2-07、D2-13、149 条 UsageError 逐语翻译、doctor/service/stats/ops typed-report、真实在线翻译、最终候选 18 屏独立签收、Windows Terminal/RTL/手机实测仍未全部关闭；完整 Goal 继续 **NO_GO / OPEN**，`RELEASE_AUTHORIZED=NO`。

Round26 的 D2-14 PASS、Round22/27 的历史视觉与 OPS 结论继续只适用于各自候选和范围，不因本轮 CI 全绿而转移或重签。以下历史正文保留原时间戳，不作为当前候选状态。

---

# 历史状态指针（2026-12-09，Round25）

当前验收入口为[第二十五轮默认字体与证书盘点报告](report-round25-font-and-cert-inventory-20261209.md)、[第二十四轮视觉与环境报告](report-round24-visual-20261209.md)、[第二十三轮交付与 CI 报告](report-round23-delivery-20261209.md)、[第二十二轮验收账本](acceptance-ledger-round22-20261209.md)及[第二十二轮证据索引](evidence-index-round22-20261209.json)。冻结产品候选 `idleleo` SHA-256 为 `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665`；Round24主实机矩阵66/0、38帧，最新独立QA对18屏为18 PASS / 0 PARTIAL / 0 FAIL。Round22隔离Pebble续期与服务重载失败回滚流程为61 PASS / 0 FAIL。本轮只读证书续期来源盘点的定向测试与隔离CLI实测通过，但未执行Bash→Go writer handoff。D2-14、D2-07、D2-13及外部终端能力仍未全部完成；所有语言按宿主终端默认字体处理，不要求额外安装专用字体。完整 Goal 仍 **NO_GO / OPEN**。

---

 > **历史记录说明：** 以下主体内容是 2026-12-02 的历史审计，不代表当前候选或最新验收状态。当前状态请以本文件顶部的第二十二轮指针为准。

日期：2026-12-02  
分支：`work/go-hardening-parity-20261119`  
起始 HEAD / 当时远程分支 HEAD：`d2151fa40981724edac398ebdc893687b86844e8`（本轮 `git fetch` 后仍一致）  
当前候选 Go 二进制 SHA-256：`01a7553e0bb30178370987be2f8fb5a3af0ffaa0eb4080f1c34f662cd296e27a`  
recover 二进制 SHA-256：`56306b9fc6a62957214acd40b559f9bf6e321268abfb5b4f1ba966031d4ff7d6`  
结论：**NO_GO（本轮实现与业务回归有实质进展，但整体验收仍不满足终端产品化主契约）**。

## 执行摘要

本轮继续在现有开发分支工作，未回退到任务包审计基线。逐项确认主分支/远程分支、分支名和工作树后继续集成。任务包中已归档的 `GOAL.md` 为主契约；局部分层背景参考图及 `SCREEN_SPEC.md`、`screens.json` 作为视觉/交互验收依据。旧工作树包含大量未跟踪历史审计材料，本轮只拟提交本目录新证据与本轮源文件，不纳入相邻旧目录。

本轮确认并修复了三项可复现体验问题：

1. 健康状态使用中性局部背景配绿色状态标志，避免整块高饱和绿底；标题重复已消除。
2. 备份操作保留默认取消确认，再调用现有 Go `backup create --json` 业务核心；结果重组为本地化状态、文件数/大小、归档路径和 SHA-256，并保留明确返回。默认拒绝不创建归档有回归测试覆盖。
3. 对外入口端口错误页不再输出内部命令退出码或叠加第二个通用返回提示；结果页等待用户明确输入返回键。

另外修复了命令输出敏感字段脱敏误伤 `MainPID` 的问题，以及 Xray systemd 重启健康检查、回滚状态渲染和六语消息问题。菜单只通过既有 Go CLI 报告/事务入口执行；没有另建业务核心。

## 验证结论

- `go test ./... -count=1`：通过；`go vet ./...`：通过；`go test -race ./internal/host ./internal/runtime ./internal/change ./internal/cli -count=1`：通过。日志在 `evidence/logs-go-*.log`。
- `python3 i18n/tools/translate_go.py --check`：通过，Go catalog 校验 355 条；i18n Python 单测 44 项通过，日志在 `evidence/logs-i18n-*.log`。
- `python3 i18n/tools/check_go_user_messages.py`：失败，报告 411 个 GAP。审计确认其中既有静态人类可见消息，也含机器格式和扫描器误报；未批量豁免。全 CLI 六语用户可见文本覆盖仍未关闭。
- 最新候选在真实 Docker/systemd、Xray `26.11.9`、Nginx 和 SOCKS 客户端环境执行 closeout：**86 PASS / 0 FAIL**；真实客户端验证 UUID 旋转、用户范围隔离、回滚后继续连接、Nginx 公有端口变更/失败回滚、备份恢复和 GeoData 本地签名源刷新。汇总 `evidence/business/terminal-final-20261202-confirmed/logs/closeout02-summary.json`。
- 六语 × 40/80/120 列 × 24/40 行，7 个真实菜单场景均 36/36，共 252 个 PTY 捕获；另有故障回滚等场景，总计 261 个捕获。候选 SHA 与矩阵的绑定依据为同一次 closeout 的候选哈希、容器内 SHA 校验、summary 及 PTY 文件位于同一 `terminal-final-20261202-confirmed` 运行目录。矩阵不等价于 18 屏逐屏通过。
- 本轮曾构建诊断候选 `6e7ae1c8…`，新备份页面一度绕过默认取消确认。发现后即将其标为无效尝试，补回确认与取消零写入测试，再构建/运行最终候选 `01a7553e…`。该无效尝试不作为通过证据；摘要见 `evidence/invalidated-backup-confirmation-attempt-20261202.md`。

## 独立视觉复审

独立 QA 对候选 `01a7553e…` 的 PTY 屏幕及参考图复核后仍判 **NO_GO**。QA 确认备份确认/结果页、端口错误页和故障回滚结果的本轮缺陷已修复。当前真实 PTY 重建图及旧候选对比图见 `evidence/screenshots/terminal-final-20261202-confirmed/`；这些是由完整 PTY transcript 重建的图像，不是物理终端拍照。

仍未达到设计参考的主要差距：

- 首页状态摘要还缺参考图的内部信息分组与更清晰的状态/菜单层级；用户列表仍是普通行条，缺少参考图式用户卡片/状态标识。
- `screens.json` 定义 18 屏；本轮矩阵只覆盖若干通用页面/交互，不能代替 18 屏逐屏实现、真实路由和验收。首页首次安装、旧版、故障、relay，以及部分成功/错误/部分结果页面仍没有本候选的完整逐屏证据。
- 没有真实物理终端、RTL shaping/阅读顺序验证或产品负责人视觉签收。PTy 字符流、渲染器截图不能证明真实终端字体与波斯语布局质量。
- 菜单路由仍有产品缺口：首次安装 I/R 仅为说明/引导，旧版迁移执行流程不完整；常用传输/域名编辑缺菜单路径；证书续期仍以 dry-run 检查为主；组件更新和测速/流量监控的常用菜单能力不足。
- 六语 catalog 完整性检查通过，但 411 GAP 审计未解决；不能以 355 条 catalog 验证或 252 个 PTY 捕获推断所有用户可见消息均已本地化。

## 交付状态与发布边界

最终任务账本见 `tasks.md`，18 屏矩阵见 `menu-coverage.json`，逐图对照见 `visual-review.md`，子 Agent 交接见 `agent-handoffs.md`，命令和文件映射见 `evidence-index.json`。此结论不是 Docker 开发候选版本通过声明。已按既有授权准备提交当前开发分支；不合并主线、不打 tag、不发布、不访问生产 VPS。待提交/推送后回填提交号和远程确认结果。

## 后续首页布局候选

候选 `5c5cdb07776375452fbb5cce2b19a3f553ba1cd350cfd6bbc131b4ed3f155b31` 在 80 列及以上分开服务健康和连接摘要，窄屏保留紧凑单卡。布局定向测试、全量 Go 测试、vet、关键包 race 和 355 条目录校验通过。该候选真实 Docker 回归已记录 Ubuntu ARM64 包索引下载失败，导致 jq 安装检查失败。后续已验证双入站、UUID 轮换、备份恢复和客户端连通，最终汇总为 85 通过、1 失败、261 份捕获。上文 86/0 与独立视觉判定对应 `01a7553e…`，本候选的最终结论单独记录。

开发分支已推送菜单改进 `7486f7c9` 与终端兼容及证据门禁修复 `ff3851f4`。后者另做六语真实 PTY 验证，6/6 在 NO_COLOR 模式下无 ESC。原色彩扫描器本地生产输出风险计数为 0。远程门禁结果以各提交的 Actions 为准。

提交 `461ffdd2` 的两个 Privacy Guard、Go parity stage gate、Go CLI catalog、预览资格与 Rill 作业已通过。查询时 Test Install、生产对等资格和容器变更验收继续运行。

提交 `8b93b6df` 已核实为远程开发分支 HEAD。简化确认页的构建 SHA-256 为 `8169579f14f9b049f13ab784b6ff3fa48358dc42697fedb33c9f90c8bf915f35`。真实 Docker 回归已启动，使用修正后的采集器保留确认前的空输入。矩阵脚本的文件数断言仅验证采集数量，验收还需逐份核对本地化确认标题、保留的目标与端口、默认取消提示及停留位置。

远程提交 `8b93b6df` 的 9 个 CI 作业均通过，[原始状态](evidence/ci-8b93b6df.json)。同源候选 `8169579f…` 的六语确认页 36/36 已通过实际转录检查。整体验收仍为 NO_GO。

候选 `8169579f…` 的隔离 Docker 回归已完成，共 86 通过、0 失败、261 份捕获。正式矩阵中 36/36 UUID 确认页通过逐份检查。新增用户取消页显示未执行更改。取消后的配置检查未留下可核验输出，单独的新增用户提交和客户端结果仍开放。

运行诊断新增六语流量采样入口，复用 Go 的只读统计查询。Docker 内真实 Xray HTTP 代理承载本地客户端请求后，在 80×24 PTY 通过菜单读取 3 次，上下行计数非零。后两次采样之间未继续送流，所以速率为 0。首次运行的固定 PATH 挂载错误及修复后转录均保留。结果仍沿用原 CLI 文本，产品化结果页与波斯语实际显示仍须复核。

后续流量结果页已改为六语进度、上/下行累计字节和返回操作。[英文 80×24 PTY 重建](evidence/screenshots/traffic-result-en-80x24.png) 显示真实 Xray 转发后的读数 159 B / 395 B。Go CLI、i18n 包及 361 条目录检查通过。当前页面仍未展示采样间速率。

后续候选接入现有采样间速率。隔离 Docker 内持续发送本地真实 Xray 代理请求，英文 80×24 PTY 显示上行 317.48 B/s、下行 788.72 B/s，验证脚本断言两项均为正值。Go CLI 测试及候选构建通过。[验证脚本](evidence/business/traffic-rate/verify.sh)与[转录](evidence/business/traffic-rate/traffic-en-80x24.pty.log)。

速率结果页在同一候选中复测 zh、en、fr、fa、ru、ko。六份真实 Xray PTY 转录均包含本地化采样提示、上下行累计量与正速率，按 0 后重新显示诊断菜单。波斯语转录只验证文案和交互，字形与书写方向仍待终端复核。

测速菜单已接入六语确认和结果。Ubuntu 隔离 Docker 的英文 80×24 PTY 验证默认取消、断网错误以及实际 Cloudflare 下载，结果 16.25 Mbps。候选由 367474fe 加源码补丁构建，哈希和转录见 evidence/business/speedtest-menu。Go CLI、i18n、测速包和 419 条目录校验通过。

测速菜单的 zh/fr/fa/ru/ko 已在 Ubuntu 断网容器真实 PTY 补测，10 份转录分别验证取消及确认后失败。连同英文，六语的确认、默认取消和错误反馈均有运行证据。实际联网测速成功证据为英文。

手动续期菜单复用现有调度器。候选 SHA-256 86d1694d9bc0776f4c88712e9445e5a36b399a3a1d99b7fdbbcfa58c111296e0，Ubuntu 真实 PTY 确认同时配置两任务时只执行 cert-renew。缺少证书时跳过；未标记沙箱被拒绝。首轮错误传入 --container 的失败转录保留。实际 ACME 签发及服务重载待验证。

### Round133 最终候选补记

定向复核后的 `5d3393123` / **r133e**（SHA-256 `7945124989f896a60829edba736c32c91757b6c2ea0751b5131f7c6288af80d2`）已通过全量 test/vet/race/catalog/build，且 **8/8 可见 CI success**。relay 已用恢复后的合法夹具重拍，维护页与英文 ok 结果页已重拍；其余结果帧保留 r133d 绑定并在账本注明。最终证据 HEAD 的 CI 在文档推送后另取快照。整体结论仍为 **NO_GO / OPEN**。
