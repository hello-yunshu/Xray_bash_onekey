# 06 — 可复现性 / 回归与专项审计汇总

## 本轮各专项发现（原始文件保留）

### D 部署与配置生成（`work/D_DEPLOY/`）
| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| D-01 | P2 | Reality 伪装目标 host:port 的端口未做数值/范围校验，非法端口被写入运行配置 | open |
| D-02 | P2 | 生成的 TLS 站点配置包含 stock nginx 1.18 不支持的 QUIC 监听参数与 `http2 on;` 指令 | open; 环境仅 stock 1.18，捆绑定制 nginx 的实际能力未在本环境验证 |
| D-03 | P2 | reality-nginx / reality-balance / relay 输出 `stream{}` 块；host stock 1.18 未加载 stream 模块，nginx -t 拒绝 | open; 捆绑定制 nginx 是否带 stream 模块未在本环境验证 |
| D-04 | P3 | `--port 0` 被静默当作默认端口（10086），未作为非法输入拒绝 | open |
| D-05 | P3 | none/xhttp 入站未提供 host 时，分享链接 host 回退为监听地址（127.0.0.1），xhttpSettings 无显式 Host | open |
| D-06 | P3 | none 模式下 redirect-port 与服务端口相同未做冲突检查（冲突校验仅覆盖 TLS 前端） | open |
| D-07 | P3 | 纯 Reality 多传输 extras（ws/grpc/xhttp）监听 0.0.0.0 且 security=none，明文链路暴露在 Reality/TLS 前端之外（需与 Bash 核对确认是否预期伪装） | open; 待与 Bash  parity 结论核对 |

结论：24 个 mode×transport 组合生成/结构/URI/Clash 全过；无真实 xray 引擎，实际通信未验证。D-01、D-04 已修；D-02/D-03 为 stock nginx 1.18 环境边界（quic/http2 on/stream 不支持），捆绑 nginx 未取到，待目标环境复核。

### E 迁移与数据完整性（`work/E_MIGRATION/`）
| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| E-01 | P1 | install_config.json 的 host、reality_balance_role、redirectPort 未导入 metadata，分享主机名与负载均衡角色丢失 | open |
| E-02 | P2 | Prepare 在 PREPARED/VALIDATED 状态可重入，覆盖快照/计划/元数据并把 VALIDATED 重置为 PREPARED | open |
| E-03 | P2 | Activating 故障回滚成功后，暂存的 Go 二进制、metadata、identity、计划与快照未清理 | open |
| E-04 | P2 | 备份清单记录 SourceArch/SourceOS，但恢复时不做架构/系统校验，跨架构恢复静默通过 | open |
| E-05 | P3 | Deactivate 仅归档 metadata，identity.json 残留在 v1/ 目录 | open |
| E-06 | P3 | 被中断的恢复在 var/tmp/restore-<id>/ 留下暂存目录，recover 不清理 | open |
| E-07 | P3 | restoreCron 将非项目行整体前置，恢复后 crontab 与原件行序不同（内容集合一致） | open |
| E-08 | P3 | 未验证项（非代码缺陷）：ACME/证书交接、真实校验器、非 raw 传输、服务属主与 geo 备份范围未在夹具中端到端跑通 | unverified |

主路径导入/导出/篡改检测/幂等通过；E-01（保留 host/balanceRole/redirectPort）、E-02（禁止 PREPARED/VALIDATED 重入）、E-03（失败清理残留）、E-04（跨架构默认拒绝）本轮已修并加回归；其余 P3 保留。

### F 安全（`work/F_SECURITY/`）
| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| F-01 | P2 | legacybridge 迁移事务故障注入钩子未隔离到沙箱根，真实主机可被触发中途崩溃 | new |
| F-02 | P3 | 部分子进程仍继承完整父进程环境变量（acme.sh 回落、acme reload、DNS 钩子） | residual |
| F-03 | P3 | host.Run 错误输出脱敏面偏窄，非私钥形态的凭据可能进入错误/诊断日志 | residual |
| F-04 | P3 | deploy.writeFileAtomic 临时文件固定名、无 O_EXCL、未强制 mode、无目录 fsync | residual |
| F-05 | P3 | metadata.json 以 0644 落盘（信息性：不含 UUID/私钥/shortId，建议统一权限分层） | residual |
| F-06 | P3 | 部分下载客户端/子进程缺重定向防护、超时或看门狗 | residual |
| F-07 | P3 | xraycfg / deploy 两包测试失败系环境预占端口所致，非产品缺陷（观察项） | observation |

`go vet`/`go mod verify` 干净；F-01 已在代码层拒绝真实根 `--fault`，F-04 改随机临时文件+fsync；F-02/F-03/F-05/F-06 记为后续加固。

### I 发布与供应链（`work/I_RELEASE/`）
| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| I-01 | P2 | publish-go-bridge.yml 的 channel 选项未限定 RC，缺少 fail-closed 的“仅预发布”守卫，可被用来创建正式 Go tag/Release | CONFIRMED |
| I-02 | P2 | HEAD 相对已发布 rc.2 漂移 17 个提交/41 个文件；文档仍把 rc.2 描述为“待 CI 签名发布”，已发布制品不含当前 main 的修复 | BOUNDARY |
| I-03 | P3 | Dockerfile 构建 Go 二进制未注入版本 ldflags，镜像内 Go 管理器回退到编译内置 0.2.0-phase04；recover 二进制未打入镜像 | CONFIRMED |
| I-04 | P3 | Dockerfile Nginx 制品下载未校验 release-manifest.json 的 Ed25519 签名，仅核对内网 tarball sha256 | CONFIRMED |
| I-05 | P3 | bridge-asset 清单无独立 Ed25519 签名；install.sh 仅校验 schema/arch/URL scheme/摘要十六进制，资产摘要由同一清单自证 | CONFIRMED |
| I-06 | P3 | 编译内置 cli.Version 回退值 0.2.0-phase04 与当前发布线 0.3.0-rc.2 不符；非 ldflags 构建会报陈旧版本 | CONFIRMED |
| I-07 | P3 | 发布工作流 F15 旧版基线固定提交 3b2a5045… 在本地克隆中对象不可用，未能核对其与 v3.3.7 基线的关系 | UNVERIFIED |
| I-08 | P3 | legacy acme.sh 引导下载未传 SHA256 固定值，仅 bash -n 语法检查；CHANGELOG “SHA256 固定”描述与该调用点不一致 | CONFIRMED |
| I-09 | P3 | 桥接迁移审计日志 /var/log/idleleo/system-writes.log 与 /etc/idleleo/logs 不在 logrotate 轮转范围 | CONFIRMED |
| I-10 | P3 | 历史快照文档仍记录旧基线 v3.3.6 / 0.2.0-phase04；README 将其指向为当前验收状态，存在误读风险 | CONFIRMED |

I-01 已修：`publish-go-bridge.yml` 仅允许 rc 通道，fail-closed 校验 `*-rc.*` 并强制 `--prerelease`；同时移除 API bridge 清单发布步骤。I-02 rc.2 漂移必须保留为发布前置说明。


## 第二轮修复摘要（46e44cb4934b）

D-02/D-03 在 xraycfg 增加 nginx 能力探测/兼容指令；D-05/D-06 修复，D-07 判定设计接受；E-05/06/07 修复；F-02/03/05/06 修复；G-02/03/05 修复（G-04 仍开放）；I-03..I-10 已处理可自主部分；H-03/04/05/07/08/09 与 L0 v3.3.7 对齐；B-R2、依赖助手、卸载入口、systemd enable/disable、伪装探测、Rill 边界已落地。详见 12 与各 work/*/FIXES.md。


## 第三轮修复摘要（6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62）

G-04 状态权限区分、D-02/D-03 deploy 侧 Nginx 能力探测与兼容渲染已落地并回归；真实 nginx 1.18 `nginx -t` 旧版站点通过，nginx 1.26.1 新版配置解析/stream 中继通过；gRPC/XHTTP 客户端真实中继、unshare root 卸载与依赖闸门补证完成。


## 第四轮修复摘要（58a6b01fbedf5c6622a74038adde600e22f9c57c）

i18n 干净树门禁修复（1699 键/171 源通过）；D-02/D-03 运行期 nginx 探测、post-install retarget、edit/generate stream 闸门；未探测 profile 恢复 Bash 现代默认（F02 通过）；deps 探测 `dbus-daemon`。干净候选 L0 83/83、F01–F28 26/28（两项环境边界）。


---

# 第五轮 P2/P3 返工记录（2026-12-23，审计分支）

- 基线恢复提交：`d18f3daaa5cd673a2c7e14300142fbe4d1debdf8`（常规提交，从 `c3b24bdb8` 恢复 `04`/`parity-matrix`/`05`/`stats`；未 force-push）
- i18n 修复提交：`6cb17db55`、`3a1ee9834`（补齐新诊断 allowlist、8 条 usage catalog 六语言条目与 `usageMessageKeys`）
- **最终候选（product_commit）：`c68165865837b17f4a6e9bed92b0299d0f9eb5d2`**
- 候选二进制（Linux arm64，`go build -trimpath -o /tmp/idleleo-p2p3-r5 ./cmd/idleleo`，`go version -m` mod 版本含 `c68165865837`）SHA256：`11a9fb4ca8d0728bc24f2ab27f590b882600af08aedc4c4e025a86510f539755`
- 本轮关闭 **66 / 120** 项（均有独立源码位置、测试名、命令与断言并在 Linux audit-vm 实跑 PASS）；**54 项仍开放**（P2=26、P3=28：PARTIAL 52 / MISSING 1 / UNVERIFIED 1），未宣称全部完成。
- 最终结论：**未完成 / NO-GO**（未满足 120 项全部关闭、独立审核 120 PASS、干净候选 L0 与 F01–F28 重跑）；Bash v3.3.7 仍为默认入口，未改 main、未打 tag、未发 Release。

- P2/P3 候选改动（`5b6a2fee3..3a1ee9834`）本轮逐项复核：66 项有真实实现+测试通过并关闭；54 项保留基线开放，详见 `work/P2P3-final/VERIFICATION.md` 与 `STATUS.md`。
