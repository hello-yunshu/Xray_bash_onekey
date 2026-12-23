# 14 — 最终发布就绪裁决（书面建议，不执行任何发布动作）

- 审计标识：`final-deep-audit-20261224`；仓库 `hello-yunshu/Xray_bash_onekey`。
- 稳定基准 A：Bash `v3.3.7` `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（仍为默认入口）。
- 开发基准 B：冻结 `origin/main` `2a446f6dd750ad51943a55d31895597069a59afc`。
- 被审计公开候选 C：`go-v0.3.0-rc.3` `71b81185de159c36d7e4590a651b58a7a5d169ec`。
- 本轮本地修复 HEAD：`8f51de4c4db07b43271857e3ae39bb8fe1b139db`（未推送/未 PR/未 tag/未 Release/未切渠道）。
- 统计真源：`05-FEATURE-PARITY-STATS.json`，由 `recompute_stats.py` 重算并输出 `MATCHES`。

## 1. 最终裁决

1. **公开 rc.3（`71b81185`）及冻结 main：不建议宣布 RC GO / 不宜继续作为已验证候选。** 冻结 main 的 `go-i18n` 用户消息门禁实测红（`container.go:108` 未分类），本轮另复现 W03 更新状态误报与 G08 分享落盘错误静默两个真实缺陷；这些修复只在本地分支，公开 rc.3 不含。
2. **本地修复候选 `8f51de4c4`：条件式 RC GO（Conditional RC GO）。** 已修复项与新增回归通过，i18n/隐私/统计门禁转绿，rc.3 公开 CI 的 real-root/preview/production-parity 等曾被 GitHub Actions 标 SUCCESS；但本地无写凭据且最终提交未触发新 CI，真实 root/迁移/公网 ACME/arm64 证据未绑定最终候选。只有满足 §3 条件后才可把候选转为可发布的 RC（下一 rc.4 或新预发布，不覆盖旧资产）。
3. **PRODUCTION GO：NO-GO。** 存在 15 项 `DESIGN_DIFFERENCE_PENDING`、30 项 `UNVERIFIED`、3 项 P2 PARTIAL，且 4 个外部/环境 P1 门禁未闭合；按发布政策当前也只允许 RC 预发布，严禁 Go 正式 tag/Release。
4. **替换默认安装入口（Bash → Go）：不可以。** Bash `v3.3.7` 继续作为默认入口；切换需用户单独批准并满足 PRODUCTION GO，本轮未执行。
5. **本轮未执行任何发布动作**：无 tag（含预发布）、无 Release、无 PR 合并、无渠道切换、无生产服务器连接、无生产签名私钥使用。

## 2. 统计（与矩阵一致）

| 指标 | 数量 |
|---|---:|
| 基准独立提取功能总数（Bash v3.3.7） | 438 |
| 矩阵行（438 基准 + 13 Go-only + 1 N11 记录行） | 452 |
| 已找到新实现对应（Bash 适用行实现覆盖） | 100.0% 代码/接口映射（不等于实测） |
| BETTER | 16 |
| EQUIVALENT | 349 |
| INTENTIONAL_DIFFERENCE（N11/R11） | 34 |
| PARTIAL | 3（N-01/N-03/N-17，P2 待裁决） |
| DESIGN_DIFFERENCE_PENDING | 15 |
| UNVERIFIED | 30 |
| MISSING / BROKEN / REGRESSION | 0 / 0 / 0 |
| NOT_APPLICABLE | 5 |
| 统计分母（总项数 = 452−5） | 447 |
| 新实现独有新增功能 | 13（全 BETTER） |
| 实际行为验证覆盖率（实测） | 27.1%（121/447） |
| 功能等价或更优比例（Bash 适用行） | 88.9%（386/434） |
| 未验证功能比例 | 6.7%（30/447） |
| P0 未解决 | 0 |
| P1 未解决 | 矩阵已复现产品缺陷 0；外部/环境验证门禁 P1=4（DEF-D-001/D-002/E-001/F-001）+ 最终候选证据未重绑 P1 门禁 |
| P2 未解决（矩阵 Fix Commit 为空） | 3（另文档披露 UX 全覆盖/部分夹具/恢复清理等 P2 限制） |
| P3 建议（矩阵未解决计数） | 0（矩阵 122 行 P3 多带历史修复提交；文档 13 保留未完成改善项） |

## 3. 条件式 RC GO 的关闭条件（逐条可验证）

| # | 条件 | 验证方法 | 关闭标准 | 负责人 |
|---|---|---|---|---|
| 1 | 把 `ab4b9d7e3`、`f93a185ec`、`8f51de4c4` 提交到候选 PR 并完成 CI | 推送分支、开 PR，复跑全部关键 workflow（go-i18n、privacy、real-root、preview/production parity、parity stage） | 全部成功且 run 绑定候选 commit；i18n 186 源/1707 消息通过；`recompute_stats.py` MATCHES | 有 GitHub 权限的维护者 |
| 2 | 重绑真实 root/systemd 验收证据 | 隔离 Ubuntu/Debian VM（真实 root+systemd，amd64；arm64 尽量实机/QEMU 并标注）跑 F01–F28、P0 17/17、L0 83/83、安装→启动→变更→重启→通信 | 0 FAIL，证据含候选 commit+二进制 SHA256；替换旧 `4be66828` 引用 | 维护者/CI 运行器 |
| 3 | 真实存量迁移/备份恢复回归 | 隔离旧 Bash v3.3.7 宿主做备份→迁移→回滚→幂等；备份篡改与无 `--yes` 负向用例 | 关键路径 PASS，配置/证书/用户/服务连续无丢失 | 维护者 |
| 4 | 真实公网 ACME 与外部 Nginx 签名持续验证 | 本地 ACME/测试公网域名跑 HTTP-01/DNS-01/EAB；发布前重取外部最新 manifest 验签 | 签发/续签/失败回滚 PASS；外部清单验签 rc=0 且 SHA 一致 | 维护者/外部仓库 |
| 5 | 用户裁决剩余差异 | 逐条确认 15 项 pending 与 ISSUE-01（Nginx 片段）是否接受；F20/F25 单独裁决 | 书面记录/矩阵 Decision Ref 更新；若接受核心能力无损则更新统计 | 用户 |
| 6 | 重新构建候选制品并记录摘要 | `packaging/build-go-release.sh` 在最终 commit 重建，记录 manifest/SHA256 | 制品 `sourceCommit` 等于候选 commit；不覆盖既有 RC 资产 | 发布负责人 |

## 4. 结论边界

- 条件式 RC GO **不等于**可以发布正式版或替换默认入口；正式版仍 NO-GO。
- 已发布的 rc.3 预发布资产不应被覆盖；修复应进入新 RC 并重新走发布审批。
- 本轮没有把未验证写成通过，也没有自行批准任何设计差异；历史自称批准仅按本轮启动词继承 N11/R11。