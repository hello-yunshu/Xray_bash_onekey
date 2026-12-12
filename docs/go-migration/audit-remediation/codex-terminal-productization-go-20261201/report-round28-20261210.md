# Round28：终端信息架构、常用任务与六语覆盖续作

日期：2026-12-10  
分支：`work/go-hardening-parity-20261119`  
基线：`c9ac2c2324b8b597eaae57f11e0fcdf95f534195`  
结论：**ROUND28_STAGE_DELIVERED / OVERALL_GOAL_NO_GO_OPEN**

## 1. 本轮从哪里继续

Round27 的整体 NO_GO 不是“菜单完全未改造”：18 个设计 ID 曾在候选 `ff6db2d` 上取得独立视觉 PASS，负责人也接受过更早的 `d036074` 界面。但用户再次指出实际界面仍简陋、繁杂且常用功能不可达。本轮没有推翻既有 Go 核心，而是重新核对当前源码、真实 PTY 和任务路由，处理仍存在的信息架构与操作断点。

开始时确认：本地与 `origin/work/go-hardening-parity-20261119` 均为 `c9ac2c232`；没有已跟踪产品改动。工作区存在被 `.gitignore` 忽略的 `menu 2.go` 等冲突副本，导致本机重复声明。这些副本被移动到临时保存目录，未删除；后续构建均在干净 HEAD 或明确同步的独立目录进行。

## 2. 实际产品变化

### 信息架构

- 首页保留稳定七类编号、真实服务/协议/端口/用户/证书状态。direct Reality 节点现在明确显示 `Nginx: not applicable`，不再通过省略制造歧义。
- 网络页由 12 项平铺改为 Guard/阻断、防火墙/Fail2ban、TCP/BBR、均衡/中转、全部任务五组。
- 证书页分为证书任务与自动续期；运行页分为服务、日志/流量、诊断与测速。
- 分组动作使用稳定路由 ID，不再依赖易漂移的整数下标；缺失引用会在初始化时直接失败，不能静默消失。
- 一级分类保留旧数字直达，并按冻结的原始序号映射；新页面数字只对当前可见列表生效。`0` 始终返回。修复了 `B` 被全局 `b=back` 抢先处理，以及证书页 `L` 与“全部任务”冲突。
- 用户页在唯一用户时自动选中；多用户仍须显式选择。新增主动 `C` 显示二维码，默认仍隐藏 UUID、链接和私钥。删除了用户列表上方多余分隔线。
- 40 列标题保留 `Idleleo / Xray` 与版本；状态、页脚和长译文继续按现有显示宽度组件折行。

### 常用任务

- 防火墙：先读取当前托管 TCP/UDP；回车保留当前列表，显式展示 old→new、地址族和断连风险，默认 No。修复了旧菜单 apply 不传端口、可能以空集合更新托管规则的风险。
- Guard：decoy 收集域名和可选额外校验 IP；证书留空由核心生成，不再要求普通用户填写 validator/systemd 路径。
- 负载均衡：接入真实 upstream 列表、后端添加/删除与确认；阻断状态、应用和关闭接入现有 `xray block` 事务。
- Fail2ban：安装、状态、卸载及缺少 ownership manifest 时的二次 `--force` 警告；第三方 jail/文件保留。
- 中转：新增仅适用于 relay 的目标/监听端口编辑，明确这是 Nginx relay listener，不是 Xray inbound；空值沿用当前值，确认后复用现有事务。
- 备份：从真实托管目录按时间列出 `.tar.gz`，支持编号、分页、直接路径和高级路径；恢复前显示变更摘要，默认 No。接入 `backup recover` 中断事务收敛。
- 证书：域名优先取已保存续期配置，其次仅从 TLS 拓扑预填；Reality SNI 不冒充 ACME 域名。固定可信托管证书路径，明确 staging/production 差异，dry-run 与真实签发/续期分离。
- 调度：接入完整 timer 的安装/移除和可读状态页，显示间隔、job、timer 与降级信息。核心目前只有整套安装/移除，因此选择“证书续期”或“GeoData”时明确提示会影响完整任务集，不伪装成单 job 开关。
- 所有写操作继续调用既有 CLI/core、锁、权限、事务、校验和回滚；没有实现第二套业务管理核心。

### 六语与扫描

- 新增导航、任务、确认、结果与状态词条，catalog 从 669 增至 **848**（以最终校验输出为准），六种语言均有文本，Go fmt 校验通过。新增译文是待复核候选，不声称母语审校。
- `check_go_user_messages.py` 从旧清单的 32 个文件扩大到 **126 个产品 Go 源**，包含未跟踪及被 ignore 的新文件；缺少 Git/非工作树时 fail-closed。
- 扫描区分：直接人类输出、UsageError、`fmt.Errorf` 内部错误链、机器配置/模板、原始诊断和纯布局格式。870 个内部错误与 31 个机器输出按精确文件+字面量分类，不能按目录豁免。
- 149 个核心 UsageError 保留原文诊断；`localizedUsageMessage` 对未逐句翻译的消息增加六语“操作被拒绝，请查看原始诊断，不能假定变更完成”摘要。**这不等于 149 条已逐语翻译。**
- 已在构造时完成本地化的 6 处 UsageError 增加显式 `Localized` 标记，避免被二次包装；零值保持旧行为。
- i18n 全量 Python 54 项在 Ubuntu/Go 1.27.4 通过，覆盖增量生成、缓存、provider 失败保护、第二次无变化和格式合同。真实在线翻译 Actions 仍无凭据，未执行，不用 fake provider 冒充。

## 3. 真实验证

### 构建与单元/集成

- Ubuntu 24.04，Docker `golang:1.27.4-bookworm`，Go module vendor。
- `go test ./internal/cli -count=1` 通过；`go test ./internal/change` 通过。
- 最后产品修复提交 `bdaaad207d17822d42c32c07abff28b96e91d047` 在 `.223` 的 Go 1.27.4 容器重新执行：全仓 `go test ./...`、`go vet ./...`、关键包 race、两二进制 build、Python **56** 项、catalog **850** 条、126 个产品源扫描均为 rc=0。分项日志与 rc 见 `evidence/round28-20261210/final-bdaaad207/gates/`。
- 最终候选 `idleleo` SHA-256：`c06af69f360fc80e86d8cf1ef4ba13c42452df5a68ca9c8ec99d858448b90789`；`idleleo-recover`：`edc70a348643823155813a54e27850ac0b3b876f686e3e23e18ed0948770a7ba`。
- 此前 `55c7e7635` 候选 `8a26746f…` 在真实删除预览复核中暴露“主用户可进入确认、最后才被核心拒绝”的交互缺陷；其部分矩阵作为 red 过程证据，不计作最终通过。`87d4ff0ed` 候选 `84e43525…` 完成过 75/0、47 份 PTY 的修复前业务矩阵。更早 `bedd8b77…`、`b5ea73e7…`、`bfa010f9…`、`e9b1b0d2…` 均只代表对应中间代码。

### 一次性 systemd 容器与真实数据面

镜像 `idleleo-e2e:24.04`（`sha256:671198e1…`），Xray 26.11.9，固定 Nginx fixture；容器 `idleleo-r28-pty` 为 privileged 一次性验收环境，结束后删除，不接触生产 VPS。

- 通过菜单真实安装 Reality 节点，生成管理器元数据，Xray active、443 监听。
- 独立客户端经 SOCKS/Reality 请求得到 HTTP 301、167 字节。
- 添加 `<added-user>` 后真实配置出现该用户，Xray 保持 active；取消用户和 EOF 路径配置哈希不变。
- 用户页显式 C 后真实调用 `share --qr`，生成终端二维码；分享证据含敏感信息，入库前脱敏。
- 菜单创建备份成功，归档位于 `/etc/idleleo/backup`；选择归档后 verify 通过，显示 2 个条目、创建时间和 GeoData included=no。
- 公开端口 443→8443：预览明确 direct Xray、无独立 Nginx 前置；确认后配置校验、Xray 运行和新端口客户端请求均通过。独立客户端再次得到 HTTP 301/167，旧 443 关闭。
- GeoData 手动刷新成功：`geoip.dat=16752043`、`geosite.dat=11707151`，Xray 重启；随后菜单入口修正为当前第 2 项。
- 调度 `install --json --container`：timer active/enabled；`remove` 后 inactive、unit 删除。只证明完整调度器安装/移除，**不证明 Xray/Nginx 组件自动更新接管**。
- 防火墙与调度取消未创建托管状态或 timer；未在真实容器应用空端口防火墙规则。默认端口保留由隔离 fixture 单元测试覆盖。

### PTY、六语与 Windows

- 最终完整真实节点矩阵（`602ec568f` / `05b09705`）：**354 项脚本检查通过、0 失败、326 份 PTY**，包含 288 个六语任务场景、响应式、ASCII/NO_COLOR、新装/旧版/故障首页和真实端口结果。
- 最终 `bdaaad207` / `c06af69f` 又补拍 **72 份确认页**（六语 × 六尺寸 × 非主用户删除预览/主用户保护）。合并目标页语义校验 **288/288、0 OPEN**：216 个非确认场景来自 `602ec568f`，72 个确认场景来自最终候选。
- 校验覆盖目标页关键文案、裸 `menu.*` 键和 `%!(EXTRA/MISSING)`；它不等于逐屏设计签收、所有业务写操作成功或原生 bidi 合格。波斯语只做逻辑文本与 pyte 还原，未证明真实终端 shaping。
- 证据包：`evidence/round28-20261210/final-bdaaad207/`（来源、压缩日志、还原文本、精选 PNG、逐项 JSON）。
- 首轮 27 帧、早期 54 个首页场景和 Windows 字节仍保留为过程证据，不与最终 288 场景相加。
- Windows 1.24 / OpenSSH 环境取得真实控制台字节与 `stty size`：英文 80×24、中文 40×24、网络分组 80×24。证据链是 Windows OpenSSH/控制台 → Ubuntu SSH/PTY → 容器内候选；**不是 Windows Terminal 桌面截图，也不是原生 Windows ConPTY 直接运行 Linux ELF**。原生 P/Invoke ConPTY 采集未成功，不能宣称 Windows Terminal/字体/桌面验收通过。

## 4. 独立审查与修复

独立 QA 对首轮 27 帧判定 PARTIAL，指出 B 键失效、备份空态、用户选择引导、调度原始输出等。B 键与空态已修复并补拍；其余通过唯一用户自动选择、调度结构化摘要和输入取消提示改进。

独立代码审查未发现 P0，但发现：relay 索引越界、`L` 键冲突、旧数字捷径未接入主循环、CA 读取错误被忽略等 P1。均已修复，并新增稳定路由 ID、初始化引用校验、主循环 `4/L` 与 `3/12` 回归、损坏 CA 配置 fail-closed 等测试。审查不代表整体 Goal 批准。

## 5. 仍未关闭 / 不得冒充通过

1. **D2-07 定时 Xray/Nginx 组件更新 handoff：仍 OPEN。** 未获无人值守 apply 的明确产品授权，也没有双组件 feed、失败/重试语义、可回滚 cron 切换和真实验收。保留旧 cron，不把“完整调度器安装/移除”当作组件自动更新接管。
2. **D2-13 可信正向组件更新：仍 PARTIAL/BLOCKED。** 没有可信且确实更新的上游 Xray/Nginx 制品及正式签名 manifest，也没有 Bash/Go 正向升级对照；同版本重装、测试签名包和降级拒绝不能替代。
3. **六语高级 CLI：仍非逐句完整。** 常用菜单和本轮任务有六语；149 个核心 UsageError 仅为本地化摘要+原文，doctor/service/stats/ops 等历史人类报告仍需 typed-report 本地化。扫描通过不等于全部输出逐语合格。
4. **在线 Actions 真实翻译：未执行。** 无凭据/受保护上下文；离线 56 项和 fake provider 测试不证明真实服务链路。
5. **18 屏完整设计签收与 owner 最新目视确认：未取得。** 最终独立 QA 为 **11 PASS / 5 PARTIAL / 2 REUSED**；relay 与 result-partial 仅是旧 `ff6db2d` 复用，home-fault、users、add-user、remove-preview、result-error 仍有明确差距。旧 18/18 不能转移到本轮。RTL 真实塑形、Windows Terminal 桌面、手机 SSH 未实测。
6. **真实公网 ACME、真实 VPS、公网 CA：未操作。** 本地 Pebble/Round26 证据只代表 LOCAL_CA 和既有证书 handoff，不扩大为本轮公网签发。
7. **OPS/正式发布：** 本轮没有重签 34 OPS、没有合并 main、tag、Release 或操作生产 VPS；`RELEASE_AUTHORIZED=NO`。

## 6. 磁盘与环境

`.223` 根盘起始约 99%、可用 1.3GB。确认 100GB 动态 VHDX 无检查点、Windows D 盘约 703GB 空闲后，仅删除多份冻结旧副本中的 `src` 构建树并压缩 journal 至 64MB，可用空间恢复约 12.4GB（88%）。保留 `out`、证据、当前工作树和运行中容器。未修改 Hyper-V 虚拟磁盘或分区；扩盘不是本轮必需，未执行。

## 7. 证据索引

- `menu-coverage-round28.json`：任务路由、真实执行器、验证级别和缺口。
- `design-screen-matrix-round28.json`：18 个设计 ID 的当前/最终/历史证据与限定判定；不是无条件 18/18 PASS。
- `agent-handoffs-round28.md`：实际并行分工、提交/未提交边界与阻断。
- `visual-review-round28.md`：before/after、实际截图和设计差异。
- `evidence/round28-20261210/evidence-index.json`：命令、rc、候选 SHA、CI 与敏感信息处理；最终证据包另有 `final-bdaaad207/SHA256SUMS`。
- `pty/`、`windows/`、`screenshots/`：脱敏后的实际转录、还原文本和精选图片。设计样例未进入实机证据目录。
