# 02 — Bash v3.3.7 功能盘点（Agent A 独立考古）

- 清单：`work/A_BASH/bash-inventory.json`，共 **434 条**（A-001…A-434），覆盖 30 个类别，无重复/漏项。
- 来源：`install.sh` 385 条 + 其他 Bash/资产 49 条；`both` 421 条，`main-only` 13 条（1 个 Dockerfile 实质变更 + 12 个 CI/验证脚本）。
- 范围证明：`work/A_BASH/coverage.json`（17,683 行 `install.sh`、541 个函数、55 个资产）。
- 方法：只读 Bash 基线，不参考 Go 实现/旧矩阵；逐条记录来源、行为、默认值、条件与验证提示。

## 类别分布（条数）

| 类别 | 条数 | 类别 | 条数 |
|---|---:|---|---:|
| ENV_VAR | 43 | LINK_EXPORT | 10 |
| DETECTION_VALIDATION | 35 | GEODATA | 8 |
| CLI_ONLINE | 33 | UNINSTALL_CLEANUP | 8 |
| RILL_AGENT | 30 | GO_BRIDGE | 8 |
| CONFIG_FIELD | 28 | INSTALL_PROFILE | 7 |
| SECURITY_METADATA | 27 | SERVICE_LIFECYCLE | 7 |
| BUILD_RELEASE_VERIFY | 23 | SYSTEMD_UNIT | 7 |
| MENU_SUB | 22 | FAIL2BAN | 6 |
| CLI_OFFLINE_MUTATION | 16 | CONTAINER | 6 |
| TRANSPORT_PROTOCOL | 16 | FIREWALL | 4 |
| UPDATE_ROLLBACK | 16 | TRAFFIC_BLOCKER | 4 |
| HIDDEN_INTERNAL | 14 | STATS | 4 |
| BACKUP_RESTORE_REINSTALL | 12 | I18N_ENV | 4 |
| EXTERNAL_RESOURCE | 12 | MENU_TOP | 3 |
| CLI_READONLY | 11 | CERT_ACME | 10 |

完整条目见 JSON；此清单是 C 矩阵的唯一 Bash 分母（434/434 映射）。
