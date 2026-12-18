# D2 七类任务对照与 Git impact map（Round158）

- 日期：2026-12-18
- 分支：`work/go-hardening-parity-20261119`
- 本轮 HEAD：`0fbd8e4ddab02b98ddc998c89b208a39d412c016`（父提交 `688946093`，Round157b 文档收口）
- 被测二进制：`idleleo` SHA-256 `00795aa6c39869a7b33c29f0da7be50f7284dfc20e05e6035213bc1dccb1d379`
- 历史 Bash 基准：v3.3.6，仓库提交 `0fa7052e51b9bd7e6ffb46bc86befb006034da3c`，`install.sh` blob `6b259f326e311a672779596ac454f027c7731924`（本地对象可读，`git cat-file` 导出的 sha256 为 `a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`，16,396 行）
- 总体状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO**。本文件不宣布 D2 整体通过。

## 0. 方法

1. 先用 `git diff` 做**产品代码影响分析**（§1），决定哪些历史证据可以复用、哪些必须重拍；不把旧候选的绿色算到当前 SHA。
2. 历史 Bash 一侧**只读分析冻结 blob**（不执行、不修改、不重跑 34 OPS 之外的业务），引用行号可复核。
3. Go 一侧优先引用**当前 SHA 真实执行**的证据：本轮 Round158（用户信号 / 非交互 / 五类命令六语）与 Round157b（端口、备份恢复、更新预检）。无法在沙箱完成的项显式 `NOT_RUN` / `BLOCKED`。
4. 分类口径按契约固定：
   - `HISTORICAL_BASH_PARITY`：冻结历史独立 Bash 的真实任务。
   - `CURRENT_DUAL_ENTRY`：当前 Bash 入口，可能委托 Go。
   - `GO_INDEPENDENT` / `GO_ONLY`：Go 独立入口的真实执行。
   - `BASH_DELEGATES_GO`：当前 Bash 实际调用 Go，不得冒充独立 Bash 对照。

## 1. Git impact map（可复核命令与结论）

```bash
git diff --stat 8c36c7794..HEAD -- internal cmd        # 空：产品代码与 Round149 基线一致
git diff --stat df8db2579..HEAD -- internal cmd        # 5 文件 +236/-5
git diff --stat 688946093..HEAD                        # 仅新增 .attachments/ 上传压缩包（不得提交）
git hash-object install.sh                             # 045be02a…：当前 Bash 入口
git cat-file -p 6b259f326e311a672779596ac454f027c7731924   # 冻结历史 Bash v3.3.6
```

| 旧证据 / 旧候选 | 与 HEAD 的产品差异 | 复用结论 | 处置 |
|---|---|---|---|
| Round149 `8c36c7794`（doctor/service/stats/logs/update 108 条、14 PTY） | `internal/`、`cmd/` **零差异** | 产品语义可直接复用；但旧证据绑定旧二进制 SHA，不能改写成 HEAD | Round158 用 HEAD 二进制**重跑** P2/P3 共 72 例（36 非交互 + 36 六语人类输出），旧记录保留原 SHA |
| Round147 `df8db2579`（252 nav + 108 typed 结果页） | `internal/cli/menu.go` 10 行、`catalog.json` 32 行、3 个测试文件（+236/-5） | **不可整体复用**：菜单/词条/证书单复数相关页面受影响 | 本轮不重拍 360 显示组合，列为 `NOT_RERUN`，由 Round158 §3 文档说明 |
| Round157b `688946093`（P1-A 端口/恢复 32 例、P1-C 24 例、P1-B 13 例） | 产品代码零差异（`688946093→HEAD` 仅文档+上传物） | 可复用为当前 SHA 的端口/恢复/更新预检证据 | 直接引用，未重跑；本文件不改写其结论 |
| 冻结 Bash v3.3.6 `6b259f32` | 与当前 `install.sh`（`045be02a`）**不同 blob** | 历史对照只能引用冻结 blob 的行号；当前 Bash 归 `CURRENT_DUAL_ENTRY` | 只读分析，未执行 |

说明：本次为浅克隆后 `git fetch --deepen=200` 取得 201 个提交，`8c36c7794`、`df8db2579`、`688946093` 均可直接 diff；更早提交不在本地窗口内，因此不引用其内容。

## 2. 七类任务对照

| # | 类别 | 历史 Bash 入口（冻结 blob 行号） | 当前 Go 入口 | 分类 | 当前 SHA 状态 | 证据 |
|---|---|---|---|---|---|---|
| 1 | 安装 / 迁移 | `install.sh` 安装编排；迁移/发现旧版在安装流程内 | 菜单 `I` 安装、`M` 迁移；CLI `xray install` | `HISTORICAL_BASH_PARITY`（历史）+ `GO_INDEPENDENT`（当前） | Go 沙箱安装 **PASS**（`--container --no-service`，mode=none/ws 与 reality/raw 模板）；真实 systemd/公网安装与迁移执行 **NOT_RUN** | `evidence/business/bash-go-task-comparison-20261207/clean-sequence/`；本轮模板安装日志 `/tmp/r158-work/logs/template-ws2.install.log`（复现命令见 README） |
| 2 | 添加 / 移除用户 | `menu_user_management`（L15823） | 菜单 `2 → A` 添加、`2 → 编号 → R` 移除；CLI `xray user add/remove` | `HISTORICAL_BASH_PARITY` + `GO_INDEPENDENT` | **新增 PASS**：添加用户输入页/确认页/高级 UUID 页 × zh/en × 4 信号 = 24 例；移除用户对象选择页/确认页 × zh/en × 4 信号 = 16 例；全部零写入、rc 精确、无 COMMITTED | 本轮 `evidence/round158-20261218/p1a-user-signal-matrix.json`（40/40） |
| 3 | 公开端口 | `modify_inbound_port`（L4334） | 菜单 `1 → 4`；CLI `change set-inbound-port` | `HISTORICAL_BASH_PARITY` + `GO_INDEPENDENT` | Round157b 32/32 取消零写入 PASS；真实端口变更结果页六语 **PASS（committed/业务验证未完成）**；完整客户端握手成功页 **NOT_RUN**（沙箱仅 HTTP 代理出网） | `evidence/round157-20261218/p1a-signal-matrix.json`、`p1c-write-success.json` |
| 4 | 证书 | `menu_certificate_management`（L15949）、`check_cert_status`（L8699）、`cert_update_manuel`（L8736） | 菜单 `4` 证书管理；CLI `xray cert status/issue/renew/clear`、`schedule` | `HISTORICAL_BASH_PARITY`（历史 handoff）+ `GO_ONLY` | 只读状态与所有权预览有历史 PASS；公共 ACME/DNS-01/EAB 与当前 SHA 证书签发/续期 **BLOCKED**（无域名/无 CA） | `evidence/business/cert-writer-handoff-round26-20261209/`、Round156 所有权预览 `removed=0 kept=2` |
| 5 | 服务 / 日志 | `menu_service_and_certificate`（L15969）、`log_rotate`（L779） | 菜单 `5` 运行与诊断；CLI `service status`、`xray logs show/clean/rotate` | `CURRENT_DUAL_ENTRY`（当前 Bash）+ `GO_ONLY` | **新增 PASS**：`xray logs show` 原始行透传 + 缺失日志本地化报错，六语 12 例；`service status` 在沙箱根**显式拒绝**（rc 2，英文常量，非本地化）——真实 systemd 服务控制 **NOT_RUN** | 本轮 `p3-human-output-six-language.json` |
| 6 | 更新 | `xray_update`（L5645）、`nginx_update`（L7110） | 菜单 `6` 维护与更新；CLI `update status/check/apply` | `HISTORICAL_BASH_PARITY` + `GO_ONLY` | **新增 PASS（只读）**：`update status` 六语 6 例，输出为稳定 `key=value` 机器契约、跨语言一致（未本地化）；`update preflight` 坏签名拒绝 13/13 见 Round157b；可信正向签名 apply / D2-07 scheduler 接管 **OPEN / BLOCKED**（无生产私钥） | 本轮 P3 更新行；`evidence/round157-20261218/p1b-update-preflight.json` |
| 7 | 备份 / 恢复 | `menu_backup_and_uninstall`（L16071）、`backup_directories`（L13763）、`restore_directories`（L14105） | 菜单 `6 → 3 → 1` 创建、`6 → 3 → 3` 恢复；CLI `backup create/verify/restore` | `HISTORICAL_BASH_PARITY` + `GO_INDEPENDENT` | Round157b：创建/恢复成功页六语 PASS、恢复取消零写入 PASS；Round147 恢复失败自动回滚 PASS；中断/断电恢复 **NOT_RUN** | `evidence/round157-20261218/p1c-write-success.json`、`evidence/round147-20261217/restore-rollback/` |

### 六语默认人类输出（本轮 P3 补充，支撑第 5、6 类）

| 命令 | 输出类别 | 六语结论 | 边界 |
|---|---|---|---|
| `doctor` | 本地化人类输出 | 六语 6 例：检查行按语言渲染（`cli.doctor.check.*`），无键泄漏 | 沙箱根：service/nginx/证书检查 SKIPPED；不查宿主机 systemd |
| `service status` | 稳定常量 | 六语相同英文常量 `service commands operate on the real system only (--root must be /)`，rc 2 | **未本地化**；真实服务控制未执行 |
| `update status` | 机器契约 | 六语相同 `configured/channel/installPath/current/sha256/appliedAt` 行 | **未本地化**（有意保留机器字段）；未配置通道 |
| `stats` | 本地化人类输出 | `cli.stats.nolisten` 六语正确，rc 3 | 未配置 `stats/api.listen`，无真实流量数据 |
| `logs show` | 原始透传 | 日志正文六语一致（按设计不翻译）；缺失文件走本地化 `operation_failed`，rc 1 | 夹具日志 2 行，非真实节点日志 |

## 3. 未关闭项（不得写作 PASS）

1. 安装/迁移的**真实 systemd 主机、公网、旧版发现与迁移执行**：`NOT_RUN`（本沙箱无 root/systemd/公网）。
2. 端口变更的**完整客户端握手成功页**与旧会话断开时序：`NOT_RUN`（Reality probe 需直连 `example.com:80/443`）。
3. 证书公共 ACME/DNS-01/EAB、BBR 真实 apply/rollback：`BLOCKED`（无域名、无 CA、无支持内核）。
4. D2-07 计划任务更新接管、D2-13 可信正向组件更新：`OPEN`（生产签名私钥不可得）。
5. 恢复中断/断电/SIGKILL：`NOT_RUN`。
6. Round147 的 360 显示组合未在当前 SHA 重拍：`NOT_RERUN`（影响分析见 §1）。
7. `service`/`update` 的人类输出尚未本地化：作为**已记录缺口**保留，未修改产品代码。

## 4. 结论

七类任务均已有**分类明确**的入口与证据；当前 SHA 新增或复用的真实执行覆盖第 2、3、5、6、7 类，第 1、4 类仅部分覆盖。D2 整体仍 **OPEN**，不因本轮新增 104 例沙箱证据而签收，也未修改门禁、账本分母或历史证据。
