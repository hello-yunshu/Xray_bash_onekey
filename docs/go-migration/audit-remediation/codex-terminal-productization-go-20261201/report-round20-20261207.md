# 第二十轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 仍为 NO_GO / OPEN。** 本轮在真实 Bash-owned TLS 安装的 Ubuntu Docker 运行中连续复现并修复了 Bridge Audit、vendor unit snapshot 两处缺陷。当前源码候选 `963a6f841305762b9fdf47e4cb6d734b9e082fe0` 的 8 条 CI 全部成功，Go 包测试与 Linux 构建在 `.223` 缓存的 Go 1.27.4 容器中通过；修复后同根迁移、权限后置条件和 Xray/Nginx 客户端检查也已运行。用户已接受的 UI 签收绑定较早的 `d036074b`；963a 候选之后的组件页、端口结果文案变化尚需实机复核和候选级签收。证书续期 writer handoff 和真实删除流程仍未完成，因此完整 Goal 不通过。

## 本轮修复

真实复现记录来自此前冻结候选 `680c4c8d…` 的一次性 Docker 运行。Bridge Audit 报告 `nginx-unit-missing`，但 apt 安装的 Nginx systemd unit 位于发行版 vendor 目录；另一条 finding 把 root 运行的 Xray 私钥报为 `0640 -> 0640`，GID 也维持错误的 `65534`。虽然 Bridge 最终完成 COMMITTED，说明审计发现和实际修复计划并不一致。

本轮代码调整：

- `internal/legacybridge/audit.go` 现在识别 `/etc`、`/run`、`/usr/local/lib`、`/usr/lib` 与 `/lib/systemd/system` 的 Xray/Nginx unit，并在备用 root 下拒绝解析到 root 外的符号链接。
- 私钥目标权限依据 Xray systemd 身份决定：root 服务使用 `0600`；非 root 服务在可解析到有效组时使用 `0640`，且校验文件实际 GID 与服务组匹配。
- `internal/legacybridge/bridge.go` 允许应用显式 GID 0 的组变更；新旧 GID 相同才表示无需 `chown`。
- 新增回归用例覆盖 root 私钥收紧、服务组读取、Ubuntu vendor unit 和 root 外 symlink 拒绝。
- `writeSnapshot` 现在从 Audit 返回的 unit 实际路径读取快照，并再次验证路径仍在所选 root 内；新增 vendor unit snapshot 回归用例。

修复前的缺陷运行保存在[桥接审计复现包](evidence/business/bridge-audit-runtime-repro-20261207/README.md)。修复后同根运行保存在[桥接审计后置复验包](evidence/business/bridge-audit-postfix-20261207/README.md)，并保留一次 `prepare` 失败尝试：vendor unit 已被 Audit 找到，但原 snapshot 仍硬编码读取 `/etc/systemd/system/nginx.service`，返回 13。后续源码已修正并重跑。

修复后同一 Bash-owned TLS root 实际运行结果：

- `bridge prepare` → `PREPARED`，之后 `bridge activate` → `COMMITTED`；Nginx unit 从 `/usr/lib/systemd/system/nginx.service` 识别并进入 snapshot。
- root Xray 私钥从 `0640` 调整到 `0600`，证书与 key 内容 SHA-256 与迁移前相同；服务 Xray/Nginx 均 active。
- root crontab SHA-256 前后相同，`auto_update.sh` 与 `ssl_update.sh` 均按降级策略保留。
- 迁移前后 Nginx TLS 客户端均 HTTP 200、`sslVerify=0`；Xray-over-WS 客户端迁移后 HTTP 200、46 bytes。
- 普通 Go 菜单证书状态页和清理预览在已迁移根目录中运行；本次没有签发 Go-owned orphan、没有执行清理删除，也没有运行证书续期任务。

最后一轮将日志目录设为宿主可写后重新运行。业务日志、PTY 和脚本末尾的服务/配置/客户端后置检查完整落盘，容器已销毁；但 SSH 包装器仍未生成独立 `runner-exit.txt`，因此不从日志推造退出码。首轮与复跑分别保存在[桥接审计修复后复验包](evidence/business/bridge-audit-postfix-20261207/README.md)的 `recheck/`、`finalrun/` 子目录。缺退出码捕获不影响已保存的逐项命令输出与后置断言，但作为证据限制保留。

## CI 与验证边界

候选 SHA `963a6f841305762b9fdf47e4cb6d734b9e082fe0` 的以下 8 条工作流均为 success：

| 工作流 | Run ID |
| --- | ---: |
| Privacy Guard（push） | 47828859306 |
| Privacy Guard（PR） | 47828893410 |
| Go preview qualification | 47828893397 |
| Go CLI catalog | 47828893389 |
| Test Install | 47828893379 |
| Go parity stage gate | 47828893479 |
| Go real-root change acceptance（container） | 47828893483 |
| Go production parity release qualification | 47828893406 |

其中 real-root workflow 使用 GitHub 的一次性 Ubuntu systemd 容器；它验证该 workflow 覆盖的 Go 变更任务，但不执行本地 `.223` 的 Bash-owned certificate bridge 夹具。CI 成功不能关闭 D2-14。

本机未配置 Go 工具链。Go 格式化、`go test ./internal/legacybridge -count=1` 和 Linux amd64 构建由 `.223` 的 Go 1.27.4 容器完成；测试 `ok`，构建二进制 SHA 为 `35ead1379e3b7ea5e89eec26e8bc67f78dd8e46217b5f6a421053d453b574b88`。本轮还完成了宿主磁盘安全清理：清空 apt 包缓存、Xray Go build/module 缓存和未使用的 Playwright 浏览器缓存；删除与现存冻结源码副本逐文件校验一致且无进程/容器引用的临时 tar 归档；删除两张无容器引用、可重建的旧 `xray-onekey:smoke-*` 镜像。没有停止或删除活动容器、工作树、历史候选或 `/srv` 其他项目数据。可用空间从约 502MB 增至 3.7GB，磁盘仍为 97%。全机占用主要在 `/home` 约 52GB、`/srv` 约 24GB、`/var` 约 11GB；其中活动 Xray 快照、ClassCore 项目和 containerd 数据不属于可安全清除的缓存。Round20 证据目录隐私扫描为 0 finding。

## 账本判定

- **D2-14：PARTIAL。** 修复后同一 Bash-owned TLS root 的 Bridge prepare/activate、证书状态/cleanup 预览、权限收紧、Xray/Nginx/TLS/Xray-over-WS 客户端前后检查已实际运行；仍缺 Go-owned 证书在迁移 root 上的真实删除以及真实续期 writer handoff、失败保留和 Bash cron 移除对照。
- **D2-07：BLOCKED / OPEN。** scheduler 尚未接管 Bash Xray/Nginx 更新写者；仍缺双组件签名源、定时 apply、每日 cadence/retry 语义、经授权的 Bash cron 回滚式 handoff 和真实上游较新制品验证。Guard 继续 fail-closed。
- **D2-13：PARTIAL。** 仍缺可安全使用的较新官方 Xray 版本以完成 Bash/Go 正向更新 apply 对照。
- **GOAL-OVERALL：NO_GO / OPEN。** 在线 Actions 翻译凭据、原生 bidi/RTL 终端、Windows/PuTTY 与手机端覆盖仍未关闭；完整视觉/菜单与 OPS 账本按 Round19 状态继续有效，但不能替代以上业务缺口。

未合并主线、未打 tag、未正式发布、未操作生产 VPS。开发分支已推送至 `work/go-hardening-parity-20261119`，当前源码候选为 `963a6f841305762b9fdf47e4cb6d734b9e082fe0`。后续文档提交不改变此源码 SHA 的 Round20 Go CI 结论。

## 证据入口

- [Round20 增量账本](acceptance-ledger-round20-20261207.md)
- [Round20 证据索引](evidence-index-round20-20261207.json)
- [桥接审计运行复现包](evidence/business/bridge-audit-runtime-repro-20261207/README.md)
- [桥接审计修复后复验包](evidence/business/bridge-audit-postfix-20261207/README.md)
- [Round19 基线报告](report-round19-20261207.md)
