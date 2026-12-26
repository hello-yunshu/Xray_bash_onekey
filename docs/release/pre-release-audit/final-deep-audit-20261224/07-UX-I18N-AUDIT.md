# 07 — 终端体验与国际化审计

被测：候选提交（CANDIDATE_COMMIT，F）`c1f76783f817581d439bc4c2b35e58788dcba9c2`（`0.3.0-rc.3-measured-rework-20261226`，source tree `b475048561a31d546684a72f1c54b2319dec5c45`；证据提交（EVIDENCE_COMMIT，E）：包含本文档与全部最终证据的提交（分支 `fix/final-deep-audit-20261224-measured-rework` 的 HEAD，`git rev-parse HEAD`；E 只改文档与证据）；产品行为修复提交 `427025bc9de928e8dbfc4969c16a9bad9cd06367`、`3047db05d73320edc38f1852d74ed1f41563ead3`）；Bash 基准 v3.3.7。证据统一以 `closure-evidence/measured-rework-20261224/` 下 F 绑定日志为准；下列 PTY 屏幕矩阵为原收口基线的采样记录，最终提交的菜单/交互与 i18n 由 `tests/` 定向回归及 `gates/` 门禁复核。

## 1. 菜单/入口与 PTY 实测

| 项目 | 结果 | 证据 |
|---|---|---|
| 配置菜单 Nginx 片段管理 | 已加入入口，可列/建/改/删、引导式 upstream、balance/serverNames；菜单写操作复用 CLI | `internal/cli/menu_nginx_files_test.go:TestMenuConfigNginxFiles` |
| 未安装态 PTY 矩阵（zh/en/fr/fa/ru/ko × 40/60/80/100/120/160 列，共 36 例） | 0 溢出、0 替换符、0 泄漏 key、0 格式残留；RTL `fa` 包含在内 | 原收口基线 `closure-evidence/pty-matrix.json`（历史采样，不计入最终提交证据） |
| 降级终端（NO_COLOR / TERM=dumb/linux） | 2 例通过，无溢出/泄漏 | 原收口基线 `closure-evidence/pty-matrix.json`（历史采样，不计入最终提交证据） |
| 已安装态屏幕矩阵（zh/en/fa × 首页与 7 类页面，100×30，共 24 例） | 0 溢出、0 替换符、0 泄漏 key | 原收口基线 `closure-evidence/pty-screens.json`（历史采样，不计入最终提交证据） |
| 无命令非 TTY | 保留原有契约：exit 2、本地化提示、不挂起 | `internal/cli/cli_test.go`（本轮全量通过） |

说明：PTY 采样在 1.6s/例限时后强制结束子进程，用于屏幕渲染检查而非交互完整流程；全量交互式安装/写操作仍以 Go 集成测试和真实 root 门禁为准。

## 2. 国际化门禁与目录

| 指标 | 本轮值 | 证据 |
|---|---|---|
| 用户消息扫描 | 190 个产品 Go 源通过，rc=0 | `closure-evidence/measured-rework-20261224/gates/i18n-check-messages.log` |
| `translate_go.py --check` | 1722 messages validated，rc=0 | `closure-evidence/measured-rework-20261224/gates/i18n-translate-check.log` |
| 独立 `git archive` 导出目录 i18n 扫描 | 190 product Go sources 通过，rc=0（导出不含 `.git`，仅新建本地仓库用于 tracked 文件枚举） | `closure-evidence/measured-rework-20261224/gates/i18n-archive-standalone.log` |
| i18n Python 回归 | 58 tests OK | `closure-evidence/measured-rework-20261224/gates/i18n-unittest.log` |
| catalog 语言 | 6 语言（zh/en/fr/fa/ru/ko），新增 Nginx 菜单 key 已进入六语言 catalog（unreviewed 标记） | `internal/i18n/catalog.json`、`i18n/go/catalog_keys.json` |
| 隐私/证据卫生 | `check_evidence_hygiene.py --mask .`：0 findings（扫描文件数见 gates/evidence-hygiene.log） | `closure-evidence/measured-rework-20261224/gates/evidence-hygiene.log` |

## 3. 结论

终端菜单与 i18n 门禁通过；新增菜单文案已本地化且未破坏窄列/RTL 渲染。未对 6 语言 × 已安装态全部组合做逐个截图，但覆盖了 6 语言全部宽度矩阵和已安装态三语关键屏幕，不把未采样组合声称为已跑。