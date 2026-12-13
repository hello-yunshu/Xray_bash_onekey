# Round88：Rill 观察状态改为只读摘要，隐藏路径、哈希和原始警告

日期：2026-12-13。

最终产品提交 `6629c8a671314b4e8427756aefe6a5050a9d04f7`，候选 `idleleo-r88a` SHA-256 `267d0c530baa6be3dfbe4a08fbbe10c415894bc4152045f2dd1cba90183e71a6`。catalog **1,245** 条，干净 detached worktree 中 **137** 个产品 Go 源消息扫描通过。

**结论：`5 → D → 4` 的 Rill 状态已不再输出 binary/config/observation 路径、SHA 和 `warning=` 原文。页面复用 `legacybridge.RillStatus`，显示 absent/unobserved/active/stale/unknown、启用状态、观察年龄和警告是否存在，并明确这是只读观察集成。全仓 Go 门禁与三组 absent 真实 PTY 通过；active/stale 未在真实 Rill 代理上验证，整体 Goal 仍 NO_GO / OPEN。**

## 实际变化

- `absent`：未安装或未发现代理状态；配置启用状态为“不适用”。
- `installed-unobserved`：已安装但尚无观察数据，使用警示色。
- `active`：最新观察在有效期内，才使用成功色；`stale`：观察过期，提示检查代理和数据链路。
- 未知状态显示未知，不根据 `Installed=true` 推断健康。
- 有配置/观察警告时只提示“存在警告”，高级详情仍由诊断或 CLI 提供；不展开可能含路径的原始文本。
- `R` 重查、`D` 进入既有诊断、`0` 返回；本页没有启动、停止、重装或修改 Rill 的动作。
- Rill 核心、观察文件、CLI 与 JSON schema 未改。

## 验证边界

`r88a` 通过 gofmt、全量 `go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1` 和 `translate_go.py --check`。

真实 PTY 覆盖 Reality 中文 80×24、TLS+WS+Nginx 中文 40×24、Reality 英文 80×24；均完成 `5 → D → 4`、状态、`r` 重查、逐级返回和进程 `rc=0`。两个节点均无 Rill，因此实拍仅证明 absent 状态，不证明真实 active/stale、无效配置或数据链路。

六语五种状态、敏感路径/SHA/原始 warning 不显示、色调和导航由单元测试覆盖。fr/fa/ru/ko 真实 PTY、真实 Rill 安装/观察/过期与数据面仍 OPEN。

独立 general-purpose 只读审查报告 **NONE**：未见可证实 BLOCKER/MAJOR，确认无写入/启停、路径/SHA/原始 warning 未展示、未知状态无成功色、导航与六语格式参数未见明显问题。审查未运行测试；其“真实 absent/active 未实测”的保留中，absent 已由主 Agent 的三组真实 PTY 补齐，active 仍未实测。

## 前后轮次

Round87 的 TCP 产品提交 `d7d1b729d` 已取得 7/7 PR + push Privacy Guard 成功。Round86 证据 SHA `d2e9c7703` 同样 7/7 + push Privacy Guard 成功。Round88 自身 CI 以 `ci-product-head.json` 最终快照为准。

其他原始报告、完整六语宽高矩阵、18 屏 owner、真实旧版迁移、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS 继续 OPEN。未合并 main、未 tag、未发布、未操作生产 VPS。
