# 06 — 退化、缺失与部分实现

统计口径见 `05-FEATURE-PARITY-STATS.json`。本文件只记录负向结果与待裁决差异，不把未验证写成通过。

## 1. 已复现的产品缺陷（本轮均已修复）

| ID | 严重度 | 缺陷 | 影响 | 修复 / 回归 |
|---|---|---|---|---|
| ABCH-W03 | P2 | `internal/schedule/schedule.go` 在已配置组件/Go 更新通道但 manifest 获取失败时，把真实 `failed` 覆盖为 `degraded` 并追加不实“未配置通道”说明 | 运维误以为只是未配置，失败记录/重试语义失真 | `ab4b9d7e3`；`TestAutoUpdateJobKeepsFailedWhenEveryConfiguredManifestFailsToLoad`、`TestAutoUpdateJobKeepsFailedForBrokenGoChannel` |
| ABCH-G08 | P2 | `xray user add/remove/uuid/email` 提交成功后 `persistShareInfo` 错误被丢弃（install/edit 已有警告，处理不一致），分享文件可能陈旧且无提示 | 管理员可能使用过期分享/Clash 文件 | `f93a185ec` + `8f51de4c4`；`TestUserAddReportsShareInfoWriteFailure` |
| ABCH-H-02 | P2→已关闭 | 上一条修复初次引入 3 处未分类 `warning: ` 字面量，i18n 门禁红灯；另冻结 main 本身已有 `container.go:108` 未分类 supervisor 标记 | `go-i18n` 门禁失败，阻断 PR | `ab4b9d7e3`（supervisor marker 精确白名单）+ `8f51de4c4`（去除字面量）；门禁通过 186 源 |

## 2. PARTIAL（3 项，P2，待裁决）

`N-01` Nginx 片段文件管理主菜单、`N-03` 上游片段引导式创建+防火墙追加、`N-17` 配置菜单到负载均衡/serverNames 接线：
- Bash 有菜单内完整片段文件管理器；Go 有 `xray nginx-files` CLI（更安全的原子写 + nginx -t + reload 回滚），但菜单不可达，需离开菜单手写 server 块并自行处理防火墙。
- 不构成核心功能缺失，但增加操作成本；按规则记 `DESIGN_DIFFERENCE_PENDING` 语义的待裁决 P2，不自行批准。

## 3. DESIGN_DIFFERENCE_PENDING（15 项）

`C-169`、`C-256`、`C-257`、`C-315` 及 11 项构建/发布/验证脚本分发差异（C-316..C-338 中的未批准项）。历史记录曾自称“已批准”，但不在本轮 §0 授权（仅 N11/R11），复测结果已更正为“待本轮用户裁决”。其中 C-256/C-315 已在旧轮通过发布打包/测试证据说明 Go 现有设计可工作，但性质仍是未裁决差异，不计通过。

## 4. UNVERIFIED（30 项）

- 真实 root/systemd 全新安装与重启后通信（DEF-D-001）、真实公网 ACME（DEF-D-002）、真实 Bash 存量迁移（DEF-E-001）、外部 Nginx 签名流水线持续产出（DEF-F-001；产品侧验签与当前线上 release 已由 Main 复验，见 09 号文档）。
- 真实多入站分享落盘/解析、Nginx 更新真实 systemd 故障注入、定时更新真实失败重试、PTY 已安装态/窄列/RTL/多语言全矩阵、远端 Release 资产重放、物理 arm64 等，详见 `13-REMAINING-LIMITATIONS.md`。

## 5. 明确无退化

- 无 `REGRESSION`、`MISSING`、`BROKEN` 行；无 P0；矩阵中无已复现 P1 产品缺陷。
- 仍有 1 项 P1 测试真实性问题未完全关闭：历史 VM8 28/28、L0 83/83 证据绑定旧提交 `4be66828`，不是 rc.3/最终修复 HEAD；必须在最终候选上重跑并绑定 SHA（见 11 号文档），在此之前不得把历史 PASS 当最终通过。