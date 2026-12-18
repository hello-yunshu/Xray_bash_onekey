# Round64：菜单备份创建、验证与真实恢复往返

日期：2026-12-12。候选 `r62`，SHA-256 `c9c96f22…bea4c`；环境为一次性 `idleleo-r43-partial`，none/ws loopback，真实 Xray 26.11.9。

**结论：一次“创建→验证→新增标记用户→dry-run→真实恢复”通过，标记用户被移除，配置精确恢复，Xray active。只代表该 none/ws 单节点，不替代全部拓扑、Bash/Go 对照或迁移验收。**

## 执行链路

1. 首页 `6 维护与更新 → 3 备份与恢复 → 1 创建备份`，明确确认包含私钥的备份风险。
2. 生成 `/etc/idleleo/backup/manual-20261212T050724Z.tar.gz`，1348 bytes；SHA-256 `e333b9bb2d2b2f3b3012c5390067196039be181fc135adc6cd7fcbd33fe92b07`。
3. 通过 `2 验证备份 → A 输入上述归档路径`，菜单显示验证通过。
4. 通过真实用户菜单添加 `r64restore`，确认配置中出现第二个用户。
5. `3 从备份恢复 → A` 选择同一归档。dry-run 显示仅替换 `etc/idleleo/conf/xray/config.json` 与 `etc/idleleo/v1/metadata.json`，并明确恢复前备份和服务重启影响。
6. 明确选择 `1` 执行恢复。结果页显示“恢复完成”“现有事务已恢复 2 个文件”，pre-restore 归档为 `/etc/idleleo/backup/pre-restore-20261212T050741Z.tar.gz`，SHA-256 `52128c06…4c9a`。

## 最终状态

- 用户恢复为仅 `me@hey.run`，`r64restore` 不再存在。
- 配置 SHA-256 为 `6badccfd30e5c002a8f87efbbc6624dce7cee3f1d0dbf8ba009215063d6c84fb`，与备份前完全一致。
- Xray active，监听 `127.0.0.1:18128`。
- 未输出或归档私钥内容；证据只含菜单转录、归档路径/哈希和状态。

## 采集事故与边界

首次脚本把备份组误认为 `6 → 2`，实际为 `6 → 3`，因此进入“组件与 GeoData”的签名源地址页并在输入前超时；没有修改组件源、配置或创建备份。修正导航后重新从首页执行，失败记录未计入通过画面。

本轮只验证一个新建归档和一次成功恢复，不覆盖：损坏归档、权限/磁盘不足、恢复中途失败、回滚失败、GeoData、Nginx/证书、Reality/TLS、迁移准备/激活或跨版本恢复。历史 D2-08 的 Bash/Go 对照结论不因此自动重签。

## 证据

`evidence/round64-20261212/`：全部流程 PTY、脱敏文本、创建/验证/预览/恢复四张 VT 重建图、`gates/summary.json`、两个归档的 SHA-256 和 `SHA256SUMS`。
