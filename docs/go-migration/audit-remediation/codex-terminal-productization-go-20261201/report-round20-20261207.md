# 第二十轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 仍为 NO_GO / OPEN。** 本轮从 Bash-owned TLS 安装的真实 Go Bridge 运行中复现了两项审计缺陷，并修正权限判定、Ubuntu systemd vendor unit 发现和显式 GID 0 的应用逻辑。代码提交 `aec743dc62` 的 8 条 CI 均成功。当前 `.223` Ubuntu 根分区已满，无法安全重新建立同根 Docker 迁移环境；因此本轮没有把 CI 结果冒充为 Bash-owned root 的运行后复验。

## 本轮修复

真实复现记录来自此前冻结候选 `680c4c8d…` 的一次性 Docker 运行。Bridge Audit 报告 `nginx-unit-missing`，但 apt 安装的 Nginx systemd unit 位于发行版 vendor 目录；另一条 finding 把 root 运行的 Xray 私钥报为 `0640 -> 0640`，GID 也维持错误的 `65534`。虽然 Bridge 最终完成 COMMITTED，说明审计发现和实际修复计划并不一致。

本轮代码调整：

- `internal/legacybridge/audit.go` 现在识别 `/etc`、`/run`、`/usr/local/lib`、`/usr/lib` 与 `/lib/systemd/system` 的 Xray/Nginx unit，并在备用 root 下拒绝解析到 root 外的符号链接。
- 私钥目标权限依据 Xray systemd 身份决定：root 服务使用 `0600`；非 root 服务在可解析到有效组时使用 `0640`，且校验文件实际 GID 与服务组匹配。
- `internal/legacybridge/bridge.go` 允许应用显式 GID 0 的组变更；新旧 GID 相同才表示无需 `chown`。
- 新增回归用例覆盖 root 私钥收紧、服务组读取、Ubuntu vendor unit 和 root 外 symlink 拒绝。

原始运行与前后检查保存在 [桥接审计复现包](evidence/business/bridge-audit-runtime-repro-20261207/README.md)。该包清楚标注为修复前运行，不代表修复后的 Docker 复验。

## CI 与验证边界

候选 SHA `aec743dc62` 的以下 8 条工作流均为 success：

| 工作流 | Run ID |
| --- | ---: |
| Privacy Guard（push） | 47822279770 |
| Privacy Guard（PR） | 47822305364 |
| Go preview qualification | 47822305318 |
| Go CLI catalog | 47822305251 |
| Test Install | 47822305291 |
| Go parity stage gate | 47822305279 |
| Go real-root change acceptance（container） | 47822305278 |
| Go production parity release qualification | 47822305272 |

其中 real-root workflow 使用 GitHub 的一次性 Ubuntu systemd 容器；它验证该 workflow 覆盖的 Go 变更任务，但不执行本地 `.223` 的 Bash-owned certificate bridge 夹具。CI 成功不能关闭 D2-14。

本机未配置 Go 工具链。Go 格式化由 `.223` 已缓存的 Go 1.27.4 容器完成；`git diff --check` 与本轮新增证据目录的 hygiene scan 通过。`.223` 查询到 `/dev/sda1` 96G/96G、仅余约 502MB，且该机仍有其他活动容器。本轮没有清理或停止他人容器、镜像、缓存，也没有用本机 Docker 替代，因此真实修复后复验仍待共享主机可用空间恢复。

## 账本判定

- **D2-14：PARTIAL。** 现已修复 Bridge 对发行版 unit 和私钥组权限的错误判断，并获精确 SHA CI 通过；仍缺修复后在同一个 Bash-owned TLS root 上完成 Go 迁移、普通菜单证书操作、真实续期或清理及 Xray/Nginx/TLS/客户端前后验证。
- **D2-07：BLOCKED / OPEN。** scheduler 尚未接管 Bash Xray/Nginx 更新写者；仍缺双组件签名源、定时 apply、每日 cadence/retry 语义、经授权的 Bash cron 回滚式 handoff 和真实上游较新制品验证。Guard 继续 fail-closed。
- **D2-13：PARTIAL。** 仍缺可安全使用的较新官方 Xray 版本以完成 Bash/Go 正向更新 apply 对照。
- **GOAL-OVERALL：NO_GO / OPEN。** 在线 Actions 翻译凭据、原生 bidi/RTL 终端、Windows/PuTTY 与手机端覆盖仍未关闭；完整视觉/菜单与 OPS 账本按 Round19 状态继续有效，但不能替代以上业务缺口。

未合并主线、未打 tag、未正式发布、未操作生产 VPS。开发分支已推送至 `work/go-hardening-parity-20261119`，当前源码候选为 `aec743dc62`。本报告、Round20 账本和证据索引将在本轮提交后绑定到新的文档 HEAD；产品源文件不再改动时，Round20 的 Go CI 仍以 `aec743dc62` 为准。

## 证据入口

- [Round20 增量账本](acceptance-ledger-round20-20261207.md)
- [Round20 证据索引](evidence-index-round20-20261207.json)
- [桥接审计运行复现包](evidence/business/bridge-audit-runtime-repro-20261207/README.md)
- [Round19 基线报告](report-round19-20261207.md)
