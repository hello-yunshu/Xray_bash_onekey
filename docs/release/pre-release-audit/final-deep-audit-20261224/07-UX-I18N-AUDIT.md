# 07 — 终端体验与国际化审计

被测：收口代码提交 `eb23483a6`（`0.3.0-rc.3-closure` 本地制品）；Bash 基准 v3.3.7。

## 1. 菜单/入口与 PTY 实测

| 项目 | 结果 | 证据 |
|---|---|---|
| 配置菜单 Nginx 片段管理 | 已加入入口，可列/建/改/删、引导式 upstream、balance/serverNames；菜单写操作复用 CLI | `internal/cli/menu_nginx_files_test.go:TestMenuConfigNginxFiles` |
| 未安装态 PTY 矩阵（zh/en/fr/fa/ru/ko × 40/60/80/100/120/160 列，共 36 例） | 0 溢出、0 替换符、0 泄漏 key、0 格式残留；RTL `fa` 包含在内 | `closure-evidence/pty-matrix.json` |
| 降级终端（NO_COLOR / TERM=dumb/linux） | 2 例通过，无溢出/泄漏 | `closure-evidence/pty-matrix.json` |
| 已安装态屏幕矩阵（zh/en/fa × 首页与 7 类页面，100×30，共 24 例） | 0 溢出、0 替换符、0 泄漏 key | `closure-evidence/pty-screens.json` |
| 无命令非 TTY | 保留原有契约：exit 2、本地化提示、不挂起 | `internal/cli/cli_test.go`（本轮全量通过） |

说明：PTY 采样在 1.6s/例限时后强制结束子进程，用于屏幕渲染检查而非交互完整流程；全量交互式安装/写操作仍以 Go 集成测试和真实 root 门禁为准。

## 2. 国际化门禁与目录

| 指标 | 本轮值 | 证据 |
|---|---|---|
| 用户消息扫描 | 190 个产品 Go 源通过，rc=0 | `closure-evidence/i18n-user-messages.log` |
| `translate_go.py --check` | 1722 messages validated，rc=0 | `closure-evidence/i18n-translate-check.log` |
| i18n Python 回归 | 58 tests OK | `closure-evidence/i18n-python.log` |
| catalog 语言 | 6 语言（zh/en/fr/fa/ru/ko），新增 Nginx 菜单 key 已进入六语言 catalog（unreviewed 标记） | `internal/i18n/catalog.json`、`i18n/go/catalog_keys.json` |
| 隐私/证据卫生 | `check_evidence_hygiene.py --mask .`：0 findings / 11395 files | `closure-evidence/privacy-guard.log` |

## 3. 结论

终端菜单与 i18n 门禁通过；新增菜单文案已本地化且未破坏窄列/RTL 渲染。未对 6 语言 × 已安装态全部组合做逐个截图，但覆盖了 6 语言全部宽度矩阵和已安装态三语关键屏幕，不把未采样组合声称为已跑。