# 02 — Bash 基准功能清单与完备性对账（v3.3.7）

- Baseline A：`v3.3.7` = `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`；`install.sh` SHA256 `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`。
- 独立提取：`work/agents/abch/extract_bash_symbols.py` 直接扫描 `install.sh` + `scripts/*.sh`，不参考 Go 实现；中间结果 `work/agents/abch/evidence/{baseline-symbols,function-reconciliation,symbol-map,reconciliation}.json`。
- 旧 434 条清单只作基础复核：其中 421 条属 `v3.3.7`（`stable_or_main=both`），13 条为 main-only（CI 脚本 + Dockerfile，列 Baseline B：`A-345`、`A-423..434`），不进入稳定基准。
- 本轮独立补出 **17 项**旧清单遗漏或拆分不足的基准功能（`A-GAP-01..17`）：
  - `scripts/file_manager.sh`（371 行、9 函数，`install.sh:4827-4867` 接线）：片段文件主菜单、列/建/编/删、引导式 `wsServers` 生成、serverNames 生成、配置菜单接线（7 项）。旧矩阵 `G-15` 称“Bash 无对应”与源码不符；旧矩阵 `G-06` 称“Bash 无按组件失败记录”也不成立。
  - `scripts/auto_update.sh:113-230`：按组件 `schema:2` 持久失败记录、同目标版本+安装器身份抑制、legacy marker 迁移、重试提示（2 项）。
  - Fail2ban：安装/jail、模块管理、自定义规则、服务/配置检查/卸载/状态（4 项）。
  - 流量阻断：状态/规则管理、GeoData 手动刷新、重置规则（3 项）。
  - `scripts/ssl_update.sh`：续签锁/预检/权限/重启恢复主流程（1 项）。
- **有效 Bash 基准 = 421 + 17 = 438 项**。矩阵另保留 1 条 N11 已裁决差异记录 `C-034`（不属独立新提取的 438 项，但需保留批准记录与实现核对）→ **439 个 Bash 行**；加 13 个 Go 独有行为行 = **452 行，452 个唯一 ID**。`NOT_APPLICABLE` 5 行后统计分母为 **447**。

## 符号完备性对账（硬门禁）

| 符号 | 总数 | 映射到功能项 | 内部/非独立功能（理由） | 未映射 |
|---|---:|---:|---:|---:|
| 函数（install.sh 539 + scripts 254） | 793 | 624 | 169（菜单渲染/校验/锁/格式/内部 helper） | 0 |
| `menu_item` | 132 | 132 | 0 | 0 |
| CLI flags | 104 | 104 | 0 | 0 |
| 配置字段（info_extraction） | 45 | 45 | 0 | 0 |
| systemd 单元（含安装时生成） | 24 | 24 | 0 | 0 |
| cron/timer 触发点 | 5 | 5 | 0 | 0 |
| i18n msgid（en 1267；其余语言同条目） | 1267 | 1139 | 128（脚本级提示，归入同域功能项） | 0 |

旧 coverage 报 541 个 `install.sh` 函数，含缩进嵌套定义且漏计 `gettext` fallback 等；本轮统一为 539 个顶层定义。完整逐条映射见 `02-INVENTORY-RECONCILIATION.json` 与上述 JSON 证据。

## 旧清单准确性结论

1. 旧清单漏掉整个 `file_manager.sh` 能力域，导致旧矩阵把 Bash 已有能力误记为 Go-only `G-15`。
2. 旧清单把 Fail2ban、traffic_blocker、ssl_update 多子命令过度合并，未达到独立可验证粒度。
3. 旧矩阵把 Bash 已存在的按组件失败记录（`auto_update.sh`）误记为 Go-only `G-06`；本轮已归回 Bash 对照，并记录 Go 在修复 `ab4b9d7e` 后的等效/更优结论。
4. 旧 406 行中 25 行把多个 A 项压到一行，2 行（C-034/C-391）无可映射 A 项，且混入 main-only 项；本轮按 A 项拆开并将 main-only 移出基准。