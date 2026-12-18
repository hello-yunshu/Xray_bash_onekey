# Round86：防火墙状态从原始规则文本改为有适用边界的摘要与逐端口详情

日期：2026-12-13。

基线为 Round85 最终产品 `63a03ab5a`。本轮产品提交 `a99f5f821` 与零检查色调修正 `b4a8b63772a71da2570b14cc1240426d5f7c0274`；最终候选 `idleleo-r86b` SHA-256：`b5bc4466187c20d2bdb1e0b77dc6ce7a7e7fbe9884d959629926026bc48762b5`。catalog **1,220** 条；在 `b4a8b6377` 的全新干净 detached worktree 中，**135** 个产品 Go 源消息扫描通过。

**结论：`3 → F → 1` 不再输出 `state=<路径>`、原始 `check:` 与 `warning=` 行。页面区分“没有 Idleleo 托管策略”和“系统没有防火墙”，并展示托管端口、协议族及 INPUT/OUTPUT 检查计数；详情按端口列出存在/缺失。全仓 Go 门禁和三组真实 PTY 通过。真实 iptables 托管规则与数据面尚未验证，整体 Goal 仍 NO_GO / OPEN。**

## 实际改动

- 复用现有 `netcfg.Status(ctx, cfg.root)` 与 `StatusReport`，没有解析原 CLI 文本，也没有改变 CLI/JSON schema。
- 未配置时显示：“尚未配置 Idleleo 托管的防火墙策略。这并不代表系统没有防火墙。”不把 `installed=false` 错译为系统无防火墙。
- 已配置时显示 TCP/UDP 端口、地址族和检查对象数；INPUT 与 OUTPUT 分开计数，避免把一个端口对象误称为一条规则。
- 有检查且全部存在才使用成功色；有缺失显示警示色；零检查使用中性色，不把“无检查”显示为“全部正常”。
- `2` 打开逐协议族、协议、端口、INPUT/OUTPUT 状态；未知协议族或状态显示“未知”，不回显原始字符串。原始 warning 仅显示数量，不展开可能含路径的原文；`StateFile`、SHA 等不进入正文。
- `R` 重新只读查询，`D` 进入既有诊断，`0` 返回；读取失败显示安全不可用页，不推断规则状态。
- apply/revert、端口与协议族输入、默认 No 确认、事务、锁、回滚和写入门禁均未改动。

## 验证

`r86b` 在 Go 1.27.4 容器通过 gofmt、`go test ./... -count=1`、`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/cli -count=1` 和 `translate_go.py --check`。

真实 `r86b` PTY：

1. Reality 节点中文 80×24；
2. TLS+WS+Nginx 节点中文 40×24；
3. Reality 节点英文 80×24。

三组均完成 `3 → F → 1`、摘要、详情、返回、`r` 重查和完整逐级退出，进程 `rc=0`。真实节点没有 Idleleo 托管防火墙状态，因此实拍是“未配置”页；没有伪造一张托管规则截图。六语词条、计数、敏感值、零检查色调和导航由单元测试覆盖，但 fr/fa/ru/ko 真实 PTY 未在本轮执行。

一位 general-purpose 独立审查者静态阅读最终实现后报告 **NONE**：未见可证实的 BLOCKER/MAJOR，确认只读、路径/警告不直接展示、计数口径明确、导航有出口。其未运行测试、未验证真实 iptables，且公共错误渲染不在审查范围内。此前另一个搜索 Agent 只返回文件位置而无结论，未记为审查通过。

## 环境与失败记录

Mac 直连 `.223` SSH 一度超时；Windows `.87` 宿主 SSH 可用，Hyper-V 显示 `ubuntu-lts` 正在运行且网络已连接，Windows 到 `.223:22` 成功。随后使用 Mac → `.87` SSH ProxyJump → `.223` 恢复容器验证，未重启 VM、未操作生产 VPS。

托管状态 PTY 曾尝试用临时 root 与 shim iptables，但：

1. 空 root 正确进入未安装首页，数字 `3` 被拒绝；复制节点元数据后进入菜单。
2. `host.ResolveBinary` 为防 PATH 注入只搜索固定系统路径，临时 PATH shim 不会被核心采用，因此全部规则显示 missing。
3. 未替换真实 `/usr/sbin/iptables`、未放宽固定 PATH，也未宣称该尝试证明了 present/missing。临时 root、shim 和候选二进制已清理；运行节点的真实规则未被修改。

采集器还因未覆盖“未配置”分支和返回层级不足出现两次失败，均修正后重跑；这些是 harness 问题，不计为产品失败，也不把失败帧当通过证据。

## CI 与未关闭项

`a99f5f821` 的 **7/7 PR 检查 + push Privacy Guard 成功**。最终 `b4a8b6377` 只改变零检查色调和对应测试，其自身 CI 在报告生成时仍有排队/运行项，见 `ci-product-head.json` 的后续最终快照；不能用前一 SHA 的绿色代替。

本轮没有关闭：真实 iptables 托管规则/数据面、TCP 状态原文、Rill 及其他报告页、完整六语宽高矩阵、18 屏 owner 签收、真实旧版迁移、secondary、全拓扑、旧会话、原生 RTL/Windows/手机、在线翻译、D2-07/D2-13 与 OPS。整体 **NO_GO / OPEN**。
