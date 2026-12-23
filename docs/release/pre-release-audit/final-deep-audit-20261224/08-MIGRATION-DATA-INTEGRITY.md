# 08 — 迁移、备份恢复与数据完整性审计

证据来源：`work/agents/def/report.md`、`work/agents/def/findings.json`、`work/agents/def/evidence/`（隔离根实测与源码复核）。

## 1. 备份与恢复（隔离根实测）

| 步骤 | 结果 | 证据 |
|---|---|---|
| `backup create` | rc=0；归档 0600；记录 archiveSha256/files/sensitive | `evidence/scratch/backup-create.json` |
| `backup verify` 完好包 | rc=0；列 managedResources/restoreLimits/entries，config.json 0600 + SHA256 | `verify-good.json` |
| `backup verify` 篡改包 | rc=1，拒绝（invalid tar header） | `verify-bad.json` |
| `backup restore --dry-run --yes` | rc=0，dryRun=true | `restore-dry.json` |
| 无 `--yes` 的恢复 | 被门禁拒绝（需显式确认） | 源码 + 单测 |

- 备份范围覆盖 conf/cert/v1/info/alerts/acme/scripts、`usr/local/nginx`、systemd 单元与 drop-in、root crontab、`.acme.sh`、xray 与 manager 二进制、分享符号链接；GeoData 可选。
- 安全：清单逐文件 SHA256/size/mode；拒绝符号链接、设备与路径逃逸；4 GiB 上限；恢复剥离组/其他写位，私钥/身份/元数据/config.json 强制 0600。
- **残留限制（DEF-E-003，P2）**：恢复是叠加合并，`pruneCandidates` 只覆盖 8 个固定文件，不会删除归档外残留；CLI 会打印人工复核警告。属已披露限制，不是数据损坏或不可恢复。

## 2. Bash → Go 迁移

- `internal/legacybridge`（audit/prepare/activate/journal/metadata/certplan/rill）对本轮单测通过；覆盖损坏 metadata、端口冲突、Reality key 缺失、重复迁移、未完成 journal、激活后漂移、第三方 crontab 保留等。
- UUIDv5 等价性实测：`--uuid5 myseed` 与 Python `uuid.uuid5(UUID(int=0), 'myseed')` 逐字节一致。
- 未知 legacy TLS 模式 `block`；用户/配置事务 journal 与失败回滚有单测。
- **DEF-E-001（P1，外部验证门禁）**：未在真实 Bash v3.3.7 存量主机上执行端到端迁移与前后语义比对；合成夹具通过不等于真实主机通过。
- **DEF-E-002（P2，待用户裁决）**：F20（不再自动 apt 装 fail2ban，改为提示先装）与 F25（不跑远端 tcp.sh，改显式 `--confirm` 事务式 sysctl）账本现标 `APPROVED_SAFE_DIVERGENCE`，但历史批准是泛化授权，不在本轮 §0 已裁决（仅 N11/R11）。本轮按规则不改写成已批准：矩阵/报告将其列为待裁决设计差异（能力仍可用，需操作员多一步预装/确认）。

## 3. 数据完整性/源码质量

- 配置、用户、Nginx 片段写入使用事务/原子写并在 reload 失败时回滚；`xray user` 身份 sidecar 与运行配置同步（含 Reality shortId）。
- 本轮修复 G08 落盘失败静默：提交成功后的分享/Clash 刷新异常现在作为 `share-info:` 警告返回，不再留下无提示的陈旧凭据文件。
- 修复 W03 更新结果覆盖：真实失败不再被写成 degraded。
- 未发现已证实的数据丢失、迁移破坏原服务或备份不可恢复缺陷；真实存量迁移、重启恢复与物理宿主验证仍是正式发布前的硬缺口。