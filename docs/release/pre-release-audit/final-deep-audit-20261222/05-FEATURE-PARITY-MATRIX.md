> **最终审计注记**：第二轮已回写 11 行、第三轮回写 C-010（固定提交 46e44cb4934b / 6b0a2e977b88），最新统计见 `05-FEATURE-PARITY-STATS.json`（open 120，P1=0；第四轮回写 C-295 于 `58a6b01fbedf5c6622a74038adde600e22f9c57c`）；本文下方为 Agent C 初始报告。
>
> **最终审计注记**：本文是 Agent C 在修复前 `50a277cbb` 上生成的独立严格基线报告。其统计与 406 行矩阵可用 `recompute_stats.py` 完整重算；但正文中“自动更新未接管 Xray/Nginx”一句与源码不符（`internal/schedule/schedule.go:580-680` 实际更新 Xray/Nginx），最终结论以 `03-GO-FEATURE-INVENTORY.md` 与 `14-RELEASE-READINESS.md` 为准。本轮修复（含 OWN-01/OWN-02 两个 P1）尚未回写该矩阵。

# Agent C 对等映射审计报告（Bash 基准 ↔ Go 新实现）

- 审计角色：独立对等映射 Agent C（本轮独立成果，不沿用历史矩阵数字/结论）
- 基准：`work/A_BASH/bash-inventory.json`（434 条 A-001…A-434，30 类）↔ `work/B_GO/go-inventory.json`（183 条 B-001…B-183）
- 产物目录：`work/C_PARITY/`
- 证据口径：本轮只读源码核对 + 离线/只读探测；`FULL_*` 仅在有源码或实测证据时给出，无证据一律 `UNVERIFIED`/`PARTIAL`，不计入通过。
- 已批准项：N11（SNI Guard 默认值回填）、R11（Bash 外壳环境变量/沙箱模型）维持 `INTENTIONAL_DIFFERENCE`，本轮不重开。

## 1. 结论摘要

| 指标 | 数值 | 说明 |
|---|---|---|
| 矩阵行数 | 406 | 对等行 C-001… + Go 独有行 G-01…G-15 |
| A 基线条目映射 | 434 / 434 | 未映射列表为空，无重复归属、无清单外 ID |
| Go 独有行 | 15 | 标 `FULL_BETTER`，Bash 无对应 |
| B 基线处置 | 129 映射 / 49 未显式引用 / 1 不可达 / 4 残留脚本依赖 | 见 coverage.json `B_baseline` |

### 对等率（双分母同时给出）

**按矩阵行数（分母 = 406 行）**

- `FULL_EQUIVALENT` 193 + `FULL_BETTER` 15 = **208 / 406 = 51.2%** 完全对等（含增强）。
- 结果分布：FULL_EQUIVALENT 193、FULL_BETTER 15、PARTIAL 128、MISSING 3、INTENTIONAL_DIFFERENCE 66、UNVERIFIED 1。

**按 Bash 原始条目（分母 = 434 条 A 条目）**

- `FULL_EQUIVALENT` 229 条，`FULL_BETTER` 0 条（Go 独有能力不占 A 条目）→ **229 / 434 = 52.8%** 完全对等。
- 分布：FULL_EQUIVALENT 229、PARTIAL 135、INTENTIONAL_DIFFERENCE 65、MISSING 3、UNVERIFIED 2。
- 若把已批准的 `INTENTIONAL_DIFFERENCE`（设计差异，非缺陷）计入「对等或可接受」：**294 / 434 = 67.7%**；剩余未闭合（PARTIAL+MISSING+UNVERIFIED）**140 / 434 = 32.3%**。

> 口径提醒：行数口径把同一用户能力合并为一行，条目口径按 434 条逐条归属；两者分母不同，不可混用。`INTENTIONAL_DIFFERENCE` 既不是对等也不是缺口，单列统计。

## 2. 统计口径与方法

- 结果枚举（仅允许）：`FULL_EQUIVALENT`、`FULL_BETTER`、`PARTIAL`、`MISSING`、`INTENTIONAL_DIFFERENCE`、`UNVERIFIED`。
- 开放项（open）= `PARTIAL` + `MISSING` + `UNVERIFIED`；按严重级别 P0–P3 统计。
- A 归属：每条 A ID 只归入一行主映射（`对应Bash清单`）；跨行列引用走 `also_appears_in`，不产生重复主归属。
- B 处置：`mapped`（矩阵行显式引用该 B 编号）、`not_explicitly_cited`（Go 能力已实现，矩阵在兄弟行承载等价能力，B 编号未被显式引用）、`unreachable`（B-061，`schedule install-legacy` 无分发分支）、`residual-shell-dep`（B-180…B-183 遗留脚本/镜像残留依赖，过渡期保留）。
- 可重算：`python3 recompute_stats.py` 仅读 `parity-matrix.csv` 与 `coverage.json`，输出 `stats.json`。

### 本轮开放项分布（open = PARTIAL/MISSING/UNVERIFIED）

| 级别 | 数量 |
|---|---|
| P0 | 0 |
| P1 | 4 |
| P2 | 59 |
| P3 | 69 |
| 合计 | 132（行级） |

## 3. 仍有差距的普通用户能力

按普通用户可感知的场景归类（行级，缺口细节见矩阵「用户影响/验证方式」列）：

1. **安装/卸载**
   - 全量卸载入口弱化：Go 仅提供 `xray uninstall`，Nginx/证书/配置需分步清理（A-012、A-219、A-220、A-221）。
   - 中转安装/服务/更新向导粒度弱化，需走通用 `service`/`update` 命令（A-070、A-083、A-084、A-085）。
2. **更新与回滚**
   - 手动 Nginx 更新未传 `tested_version`，「按已测试版本回退」一层在手动路径被跳过（A-048、A-155、A-161）。
   - 调度自动更新 layer2 目标取默认源；自定义渠道下回退版本来源与渠道不一致（B-R2，A-156）。
   - Go 调度尚未接管 Xray/Nginx 自动更新，遗留自动更新 cron 过渡期保留（A-036）。
3. **服务生命周期**
   - systemd 开机自启的 enable/disable 开关未在 CLI 暴露，`Enabled` 状态仅查询（A-137、A-138）。
   - 无「停止全部服务」一键入口（A-139）。
4. **配置与用户**
   - 既有用户 email 改名无独立编辑入口（A-109）。
   - 监听地址的 env 覆写路径缺失，需改用 `--listen` flag（A-069、A-104、A-120）。
5. **诊断与校验**
   - 伪装站点能力探测弱化：nmap TLS1.3/X25519/HTTP2 探测未移植，Go 仅做域名格式校验（A-370）。
   - 域名记录一致性、CIDR 重叠、公网能力探测等自检部分具备（A-382、A-383、A-384、A-386、A-387）。
6. **运维发现性（隐藏/缺参命令）**
   - 统计 enable/disable/repair-listen/reset、日志 show、阻断 apply/off、TLS 版本等子命令缺必填参数时打印 usage（exit 2），无默认视图；部分隐藏位置子命令不在顶层帮助枚举（A-003、A-005、A-016、A-046、A-055、A-080、A-081）。
7. **依赖与基础环境**
   - Go 管理器不运行系统包管理器，缺依赖时无法自助安装；无包安装助手封装（A-391、A-392，MISSING）。
   - 文件句柄等其余 sysctl 基础优化未完全覆盖（A-393）。
8. **Rill 外部组件边界**
   - Rill 安装/卸载/校验的服务文件由外部 bundle 脚本落盘，Go 侧仅编排验签/解包；外部脚本缺陷会传导到本机服务层（A-026、A-227、A-233、A-234、A-237、A-238、A-252、A-253、A-254、B-176）。

## 4. 风险最高 10 项（按优先级）

| # | 级别 | 条目 | 风险 | 矩阵行 / A ID |
|---|---|---|---|---|
| 1 | P1 | OWN-01 公网 IP / 分享 host 回退本地链路/内网地址 | NAT/多层 NAT/云主机场景下，分享链接 host 可能写成内网或链路本地地址，客户端不可达；`isLocalIPv4` 未排除链路本地/私有内网，Reality/None 场景回退 LocalIP。 | C-292 / A-388 |
| 2 | P1 | OWN-02 手动 Nginx 更新 layer2 缺口 | 手动路径构造 Spec 未设 `TestedVersion/TestedManifestSource`，TestedVersion 为空时 layer2 直接 skipped；健康/重启失败只走备份恢复→停止，缺少按已测试版本回退一层。 | C-047、C-059、C-065 / A-048、A-155、A-161 |
| 3 | P1 | B-R2 调度自动更新 layer2 取默认源 | 调度 `FetchVersions(Options{})` 空选项，忽略渠道清单/版本 URL；自定义渠道下「已知良好版本」回退来源不可靠。 | C-060、C-345 / A-156、A-085 |
| 4 | P2 | E-01 迁移 host/balanceRole 往返证据不足 | 旧配置导入快照读取字段不全，host/balanceRole 往返缺夹具证据；迁移后配置完整性部分具备。E_MIGRATION E-01 仍 open。 | C-121 / A-217 |
| 5 | P2 | 依赖安装 / 包安装助手 MISSING | Go 不执行 apt/yum/apk，缺依赖时无法自助安装，也无包管理器封装助手；需预装依赖。 | C-295、C-296 / A-391、A-392 |
| 6 | P2 | 全量卸载/清理入口弱化 | 无一键全量卸载，Nginx/证书/配置/中转需分步清理，残留清理完整性待隔离环境验证。 | C-010、C-123、C-124、C-125 / A-012、A-219、A-220、A-221 |
| 7 | P2 | systemd 开机自启开关未暴露 | 单元 Apply 并校验 active，但无 `systemctl enable/disable` 等价入口；自启状态需在主机侧处理。 | C-380 / A-137、A-138 |
| 8 | P2 | 自动更新调度未接管 Xray/Nginx | Go 仅经发布渠道自更新管理器二进制；遗留 Xray/Nginx 自动更新 cron 保留，过渡期双轨。 | C-035、C-349 / A-036、A-079 |
| 9 | P2 | 伪装站点能力探测弱化 | 未移植 nmap 对 TLS1.3/X25519/HTTP2 的探测，仅域名格式校验；Reality 伪装目标可达性判断依据不足。 | C-274 / A-370 |
| 10 | P2 | Rill 外部 agent 脚本边界 | 安装/卸载/校验/服务文件由外部 bundle 脚本落盘，Go 编排层无法保证外部脚本行为；服务残留与缺陷传导风险。 | C-024、C-131、C-137、C-138、C-141、C-142、C-156、C-157、C-158 / A-026、A-227、A-233、A-234、A-237、A-238、A-252、A-253、A-254 |

补充：阻断/Fail2ban 高级规则与自检、统计/日志/阻断命令的默认视图与发现性为 P2 易用性缺口（见 §3.7）。

## 5. 未验证边界（UNVERIFIED / 未复测）

- **明确 UNVERIFIED**：A-134、A-135（公钥解析 / UUIDv5 派生用途与粒度待夹具回归）；行级 UNVERIFIED 1 条。
- **PARTIAL 中标注「未复测」**：多数 PARTIAL 行仅完成静态/只读核对，尚未在真实环境演练，包括：日志/阻断/TLS 默认视图、自动更新端到端、卸载清理完整性、中转向导与更新、旧 cron 清理、调度条目枚举与归属断言、Rill 安装/卸载端到端、容器入口与镜像内容、系统兼容矩阵等。
- **本轮未 exercised 的真实环境路径**：真实公网 ACME 签发/续期、真实公网出口 IP 探测、真实 systemd timer/服务运行态、Bash→Go 端到端迁移、真实域名/双栈解析。这些场景在矩阵中保留 PARTIAL/UNVERIFIED，不以单测或沙箱结果冒充实测通过。
- **B 未显式引用 49 条**：均为 `implemented` 状态，能力由兄弟行承载；仅 B 编号未在矩阵证据中显式列出，不构成已确认缺口。
- **环境限制**：本轮离线/只读核验在 `GOMAXPROCS=1`、vendor、`GOPROXY=off` 下进行；未修改产品代码或其他目录。

## 6. 与历史矩阵 / 旧统计的显著差异

历史文件 `docs/release/pre-release-audit/04-FEATURE-PARITY-MATRIX.csv` 仅作线索，本轮未复制其数字/结论。

| 维度 | 历史矩阵（旧） | 本轮（新） |
|---|---|---|
| 行/条目基准 | 183 行，按 Go 能力侧归集 | 406 行，按 Bash 434 条逐条归属 |
| FULL_EQUIVALENT | 167 | 193（行级）/ 229（A 条目级） |
| FULL_BETTER | 13 | 15 |
| INTENTIONAL_DIFFERENCE | 2 | 66（含 R11/N11 及 CI/发布工具链等非宿主运行时项） |
| PARTIAL | 1 | 128（行级） |
| MISSING | 0 | 3 |
| UNVERIFIED | 0 | 1（行级） |

**主要差异说明**

1. **基准不同**：旧矩阵以 Go 能力侧（183）归集，本轮以 Bash 基准 434 条逐条映射，覆盖面与颗粒度不同，行数与计数不可直接对比。
2. **证据标准更严**：旧版大量判 FULL 的条目，本轮在缺真实环境/实测证据时降为 PARTIAL 或保留 UNVERIFIED；旧版「近全量对等」的结论本轮未复现。
3. **缺口显性化**：旧版 PARTIAL 仅 1 条；本轮把隐藏子命令发现性、缺参默认视图、外部脚本边界、包管理器缺失、自启开关、迁移往返等边界独立成行，纳入开放项跟踪。
4. **已批准差异单列**：R11（外壳 env/沙箱模型）、N11（SNI Guard 默认回填）及 CI/发布验证工具链（A-412…A-434，非宿主运行时）归为 `INTENTIONAL_DIFFERENCE`，不计入缺口。
5. **未重开已裁决项**：N11/R11 按 2026-12-22 用户裁决维持 `INTENTIONAL_DIFFERENCE`。

## 7. 交付物清单（`work/C_PARITY/`）

| 文件 | 说明 |
|---|---|
| `parity-matrix.csv` | 新对等矩阵（20 列，含 `also_appears_in`），406 行 |
| `coverage.json` | A 434 条映射/未映射/重复归属、B 183 条处置、各结果/级别/分类计数、Go 独有计数 |
| `stats.json` | `recompute_stats.py` 重算后的机器统计 |
| `recompute_stats.py` | 独立重算脚本，仅读 CSV + coverage.json，输出 stats.json |
| `emit.py` | 矩阵/覆盖率生成器（汇总 m0…m3 行模块，含 434 全覆盖断言） |
| `build_matrix.py` / `rows_rest1.py` / `rows_rest2.py` / `rows_missing.py` | 行定义模块（按 A 条目区间/分类） |
| `REPORT.md` | 本报告 |

### 复算方式

```bash
cd work/C_PARITY
python3 emit.py            # 由行模块重建 parity-matrix.csv 与 coverage.json
python3 recompute_stats.py  # 读 CSV + coverage.json，刷新 stats.json
```

校验要点：coverage.json 中 `A_baseline.unmapped` 为空、`duplicate_ownership` 为空；`A_baseline.mapped_primary = 434`；stats.json `open_total = PARTIAL+MISSING+UNVERIFIED`。
