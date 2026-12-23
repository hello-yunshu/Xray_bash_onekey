# 08 — 迁移与数据完整性（Agent E）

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

## 修复核对

- E-01：`legacybridge` metadata 往返保留 `Host`、`BalanceRole`、`RedirectPort`，配置导入快照不丢字段。
- E-02：`Prepare` 对 PREPARED/VALIDATED 状态拒绝重入，避免覆盖待激活事务。
- E-03：失败/回滚路径清理 installed/candidate/recovery/legacy backup/metadata/plan/snapshot；`Deactivate` 保留 metadata 归档（cleanup=false）。
- E-04：跨架构恢复默认拒绝，需显式 `--allow-cross-arch`。

## 证据与限制

- `work/E_MIGRATION/REPORT.md`、`findings.json`、`evidence/`。
- 真实 root/systemd 的端到端 Bash→Go 迁移未在宿主执行；以隔离夹具/单测覆盖主路径与失败注入。
