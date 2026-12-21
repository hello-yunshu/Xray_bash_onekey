# 15 — P2/P3 最终去向表（2026-12-21 收尾轮）

> 结论口径：已关闭=有真实/仿真/虚拟环境验证证据；需条件=代码路径存在或部分存在，但缺外部环境/数据条件；不做=产品范围取舍（不改变核心功能面）；需用户决策=会改变功能范围或涉及发布边界。
> 仿真/虚拟环境均明确标注，不冒充真实公网/物理环境。矩阵统计以 `04-FEATURE-PARITY-MATRIX.csv` 的 `结果/修复提交` 为准（`recompute_stats.py` 校验 MATCHES）。

## 1. P2 汇总（p2Open=82，含 3 个 FULL_BETTER Go 独有）

- 已关闭（验证完成）：51 项（原环境受限 43 项 + W02/W08/W09/W13/W14/W16 6 项仿真/虚拟环境真实资产验证 + GO05/GO06/GO07 3 项 Go 独有增强 + P11 本轮修复关闭）
- 需条件：11 项（另 3 项 GO01/GO02/GO03 为 P3，见 §2；用户已确认真实公网类随公网测试豁免，不阻塞 RC）
- 待用户决策：3 项（G14/W01 用户已接受“不做”，R07 用户已定调“不发 Go 正式版、可发 RC 版”；见 §1.3）
- 不做（产品取舍）：18 项（用户已接受按建议不做）

### 1.1 已关闭（验证通过）

全部 51 项：C07, C09, C11, C12, C18, C20, C21, G03, G07, G09, G11, G15, GO05, GO06, GO07, I09, N02, N03, N09, P03, P11, R01, R02, R03, S01, S02, S03, S05, S06, S09, S10, S12, S16, S17, T07, T09, T12, T13, T14, U08, U10, W02, W04, W05, W06, W08, W09, W13, W14, W16, W17。

- P11：本轮修复（68cb216ad）：`--rewrite-config` 模式切换读取旧运行时配置，复用旧主用户 email/UUID 与当前传输的 path/serviceName，命令行显式参数优先；`TestRewriteConfigReusesIdentityFromExistingRuntime` 通过。

其中 6 项 UNVERIFIED 结论：
- W02：仿真环境单 Ed25519 临时密钥完成签名-发布(apply)-验签-回滚闭环，密钥未入库并已清理，仅记录 SPKI SHA256 `59221067…97bf`。
- W08/W09/W13/W14/W16：虚拟环境 arm64 Ubuntu24.04 systemd 容器 + 真实 Rill canonical 1.10.0 bundle/native zig 资产（implementation.json buildCommit 193f26a4）完成安装、7 个 systemd 单元、mode 切换、verify/diagnose/timeline、route-stage/auto/fuse-ack、升级保留模式与两阶段卸载/重装。
- GO05/GO06/GO07：Go 自更新签名通道、原生 TCP BBR+fq、声明式调度器，本轮 FULL_BETTER。

### 1.2 需条件

| 编号 | 功能名称 | 结论 | 理由 |
|---|---|---|---|
| C08 | -6/--add-servernames | 需条件 | 环境/实现条件：无独立文件管理器；多名称 fragment 清理受托管配置模型限制；当前单文件 serverNames/upstream 管理已覆盖主路径 |
| C23 | 卸载与脚本自更新 | 需条件 | 需条件：旧参数卸载已实测；-u 自更新依赖 W02 签名通道，已在仿真单密钥闭环验证，真实生产密钥托管待决策 |
| N06 | 自定义 Nginx 监听端口/重定向 | 需条件 | 需条件：真实 nginx 1.30.9 已通过 install nginxVerified=true 与 80 重定向模板 01-xray-80.conf；自定义 80 端口/重定向仍需产品化扩展 |
| N07 | SNI Guard 策略三选一 | 需条件 | 需条件：真实 nginx 下 isolate 03-isolate.conf 已生成；decoy 策略需托管 Nginx（/usr/local/nginx）完整产物，仅离线外部 nginx 环境被拒（此环境缺托管 prefix） |
| T02 | 原生 ACME 签发（lego） | 需条件 | 需条件：Pebble 仿真（自签 CA+Docker DNS）完成签发/强制续期/默认窗口续期/跳过续期；无 revoke 产品动作、clear 未测；真实公网 CA 需真实域名与入站条件 |
| T05 | 域名与 A/AAAA 校验 | 需条件 | 需条件：域名与 A/AAAA 多校验/探测需真实 DNS/公网环境，不伪造；本地校验路径已测 |
| T06 | 公网 IP 选择/检测 | 需条件 | 需条件：公网 IP 自动检测需外部公网探测服务可用性与隐私取舍，Go 不默认自动探测 |
| S04 | Fail2ban 安装配置 | 需条件 | 需条件：fail2ban 依赖包安装交由系统包管理器（Go 不执行 apt），真实 CI jail 安装/启动已验证 |
| S13 | 流量拦截菜单（4 规则类） | 需条件 | 需条件/与 Bash 等价限制：真实 GeoData + xray 26.11.9 下 ads/bittorrent/private-ip 与 geoip:ru/ir/cn 通过；geosite:ru 等因当前真实 geosite.dat 无该标签被拒，与 Bash geosite:<cc> 同一限制 |
| S14 | 国家/地区拦截 | 需条件 | 需条件/与 Bash 等价限制：Go 接受 7 个预设 code 并生成 17 条规则；当前真实 geosite.dat 仅 cn/category-ads-all 可解析，非 cn 域拦截需自定义规则或上游数据更新 |
| R12 | 持久化文件与字段 | 需条件 | 需条件：持久化 schema 字段与真实 Bash 迁移字段需真实 Bash 存量安装环境（acme.sh/Rill/RillML 安装态）迁移验证 |

### 1.3 需用户决策

| 编号 | 功能名称 | 结论 | 理由 |
|---|---|---|---|
| G14 | 完全卸载 | 不做（用户确认） | 产品取舍：用户接受按建议不做；Rill 两阶段卸载 intent/重装已在 W08/W09/W13/W14/W16 覆盖，不再扩展 RillML 全量卸载编排 |
| W01 | 脚本自更新 | 不做（用户确认） | 产品取舍：用户接受按建议不做；脚本级自更新通道信任/URL 策略不纳入 Go 默认入口 |
| R07 | Go 打包/发布引导 | 仅 RC（用户决策） | 发布边界：用户确认**不发 Go 正式版，可发 RC 版**；RC 走预发布通道，不打 Go 正式 tag、不创建正式 Release、不改 Bash 默认入口；首次 RC 触发 run 50782590612 被 Phase 04 release gate（adapter 导入包断言）拦下，待决策修正后重跑 |

### 1.4 不做（产品取舍，理由）

| 编号 | 功能名称 | 结论 | 理由 |
|---|---|---|---|
| M11 | Nginx 配置三级菜单 | 不做 | Go 不复制 Bash 三级 Nginx 配置菜单，能力由对应命令承载（菜单/向导已覆盖常用路径） |
| M12 | 查看信息三级菜单 | 不做 | 信息/日志菜单已在菜单 1/5 组覆盖；iftop 外部实时监控不在 Go 范围 |
| M16 | 其他工具菜单 7 项 | 不做 | 原 7 项工具分散到菜单 3/5/6 组，能力可达；iftop/统计开关等差异属产品设计取舍 |
| C15 | Fail2ban 系列 CLI | 不做 | fail2ban 定位为显式 jail/status/banned/trust CLI；不复制 Bash 旧参数映射与自定义规则编辑器 |
| C22 | 端口流量与 TCP 加速 | 不做 | TCP 加速已有原生托管命令；iftop 实时流量监控不在 Go 范围 |
| C24 | 隐藏/内部参数与分阶段派发 | 不做 | 隐藏/内部参数与分阶段派发属 Bash 内部实现，不对外开放兼容 |
| I12 | Reality Nginx 前置与均衡决策 | 不做 | Reality 前置/均衡引导决策属安装流程交互取舍，Go 以显式 --mode reality-nginx/reality-balance 参数表达 |
| U09 | target 重置 | 不做 | target 重置 (--reset-target) 语义与 Go 主/附加目标模型不同，属功能范围取舍，不做 |
| P04 | 向现有配置添加传输 inbound | 不做 | 逐 inbound 追加模式与当前“配置重生成”事务模型冲突，按重生成策略不做 |
| P09 | target/serverNames/privateKey/shortIds 联动修改 | 不做 | target/serverNames/privateKey/shortIds 联动修改扩展未实现，属功能范围取舍 |
| N08 | decoy 伪装站搭建 | 不做 | decoy 伪装站生成/维护不在 Go 范围（需托管 Nginx 且涉及站点内容）；保留 isolate/reject 策略，decoy 仅在不支持的环境返回明确错误 |
| N12 | Nginx upstream 文件管理 | 不做 | Go 采用 balance add/remove/list 的显式上游模型，不复制 Bash 多 fragment 文件管理器（产品设计取舍） |
| N13 | Nginx serverNames 文件管理 | 不做 | Go 通过 guard set --server-names 原子写入 serverNames，不提供多文件增删管理界面（避免破坏托管配置） |
| S07 | Fail2ban 管理菜单 | 不做 | fail2ban 管理采用非交互 CLI 子命令，不复制 Bash 交互菜单与模块启停（产品取舍） |
| S08 | Fail2ban 模块启停 | 不做 | fail2ban 模块启停未实现，属范围取舍（保留标准 jail 集，运维可直接用 fail2ban 管理） |
| S11 | Fail2ban 自定义规则 | 不做 | fail2ban 自定义 jail/filter 编辑未实现，属范围取舍（可手工放置 /etc/fail2ban 规则） |
| G08 | 基础信息/分享/二维码/Clash | 不做 | xHTTP 的 Clash 渲染需 Clash 内核能力；Go 已通过 clash-xhttp-unsupported 警告明示，不伪造 |
| G10 | 端口实时流量(iftop) | 不做 | iftop 端口实时流量监控未实现，属外部工具/产品取舍；统计采样已有 |

## 2. P3 逐项结论（9 项）

| 编号 | 功能名称 | 结论 | 理由 |
|---|---|---|---|
| N11 | SNI Guard 默认值回填 | 不做 | 不做：SNI Guard 默认值回填差异不影响功能与安全（低风险），保持现有默认 |
| R11 | 环境变量行为开关 | 不做 | 不做：环境变量行为开关为 Bash 兼容细节，Go 以显式参数/子命令控制 |
| GO04 | 事务日志/更新锁/崩溃恢复 | 已关闭 | 已关闭：FULL_BETTER，事务日志/更新锁/崩溃恢复已通过本轮复测 |
| GO09 | 机器可读 JSON 输出与统一退出码 | 已关闭 | 已关闭：FULL_BETTER，JSON 输出与退出码本轮复测通过 |
| GO10 | doctor / ops summary / status 诊断聚合 | 已关闭 | 已关闭：FULL_BETTER，doctor/ops summary/status 聚合本轮复测通过 |
| GO12 | 容器根目录/沙箱安全模式（--root marker/--container） | 已关闭 | 已关闭：FULL_BETTER，--root marker/--container 安全模式本轮复测通过 |

## 3. 验证环境声明

- T02 ACME：**仿真环境**（Pebble 源码自编译 + 自签 CA + Docker 内部 DNS 别名，非真实公网 CA）。
- W02 签名：**仿真环境**（单 Ed25519 临时密钥 + 127.0.0.1 HTTP manifest 服务；密钥文件在 /tmp 临时生成、验证后删除，不入库）。
- Rill：**虚拟环境**（arm64 Ubuntu24.04 systemd 容器，真实 Rill 1.10.0 canonical bundle 与 native zig helper/kit 资产，非物理机/公网）。
- Nginx/GeoData/Xray/iftop：虚拟容器内真实 nginx 1.30.9、真实 xray 26.11.9、真实 Loyalsoldier GeoData（sha256 geoip ccffaf79… / geosite 31d02d84…）、真实 iftop 已安装；非公网数据面。
