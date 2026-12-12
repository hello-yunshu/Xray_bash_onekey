# 第十一轮验收报告 · 2026-12-07

## 结论

**整体 NO_GO / OPEN。D2-14 从状态读取 PARTIAL 推进到真实续期及 CA 失败恢复对照 PARTIAL，尚不能关闭。** 本轮没有修改产品源码；用户已明确接受 d036074 的实际界面，本轮证书证据来自 `edc263d4` 的最新 Go 产品代码构建和冻结 Bash `0fa7052e`。证据均在 Ubuntu `.223` 的一次性 Docker/systemd 节点中产生，不涉及生产 VPS。

## 本轮真实运行

- **Go r16**：固定 Go 1.27.4 镜像在 `.223` 构建当前产品源码，`idleleo` SHA-256 为 `d31c469f2fdef976f7dbbd4c7fc20b2fb238836e063bed2af364fda651a447ac`。真实 Pebble HTTP-01、Go 证书菜单、Xray 26.11.9 和客户端路径完成 Phase G **33 PASS / 0 FAIL**：dry-run 不写入、真实换发证书且 TLS 验证成功、未到期不重启、CA 不可达保留旧证书并告警，客户端续期后继续传输。
- **冻结 Bash 真实菜单**：真实 acme.sh HTTP-01 首次签发后，菜单“证书状态”确认触发 `acme.sh --cron` 续期。指纹由 `ECAC7BA2…` 变为 `B713B082…`，serial 同时变化；Nginx TLS 续期前后均 HTTP 200、verify 0。
- **真实数据面**：带当前证书 SHA-256 pin 的 Xray 客户端经 Nginx `/ws`（101）进入 Xray VLESS，再到隔离 HTTP origin，返回 **HTTP 200 / 70 bytes**。
- **真实失败恢复**：CA 端点不可达时，Bash PTY 明确显示 acme.sh 续签失败；证书和私钥 SHA-256 与 serial 保持不变，Xray 最终恢复 active，Nginx 保持 active。故障菜单在一轮十次、每次约十秒的 acme.sh 重试后结束。
- **真实截图**：Bash 与 Go 的更新后/失败后页面保留原始 PTY 和终端渲染图片；画面是当前二进制实际输出重建，不是任务包设计图。路径见下方证据入口。

完整环境、构建摘要、原始日志、实际菜单转录、截图和失败尝试见 [D2-14 生命周期证据包](evidence/business/bash-go-cert-lifecycle-20261207/README.md)。

## D2-14 为什么仍是 PARTIAL

Go r16 证明了 Go 管理自己的安装状态时的签发/续期、dry-run、未到期和 CA 失败行为；Bash 菜单证明冻结 Bash 的真实续期和失败恢复行为。但 Go 管理菜单在 Bash-owned 安装上仍安全地呈现迁移门禁。本轮没有为消除门禁而伪造 Go 所有权，也没有在同一 Bash-owned root 上完成真实迁移后再走 Go 普通证书菜单的 cleanup/ownership 对照；Bash 侧也没有等价的安全清理同任务路径。没有覆盖公网 CA、生产客户端 pin 轮换或真实外部 upstream。

第十一轮账本明确保持 PARTIAL，不把不同容器和不同菜单入口描述成完整同机迁移对照。

## 其余未关闭项

- **D2-07**：无经过验收的完整 ownership handoff。独立只读复审确认迁移桥已有 update lock 与 journal/rollback，但仍保留 Bash 的 Xray/Nginx 更新 cron，Go 没有完整等价写入方；证书账号/材料的同根交接也未验证。Go 写入 Guard 应继续 fail-closed，不能只删除 cron 或放松 Guard。复审详见 [Agent 工作记录](agent-handoffs.md)。
- **D2-08**：活动 Xray 下 Bash restore 的 `Text file busy` 失败仍在；停服条件路径通过不等于原缺陷已修复。
- **D2-13**：Bash 安全拒绝降级已证实，但没有安全可用的新版本用于正向更新与 Bash/Go apply 对照。
- **终端/语言边界**：Actions 在线翻译缺凭据；原生 RTL bidi、Windows 与手机 SSH 终端无可执行硬件/客户端环境。
- **整体范围**：18 屏 17 PASS / 1 PARTIAL，负责人已签收 d036074 当前界面；原生 bidi 仍 PARTIAL。签收不替代上述业务与平台资格。

## 分支和 CI

本轮开发起点为授权分支 `work/go-hardening-parity-20261119`、HEAD `38e4d7796832a1e1fcf3437e4f390928d4aeca08`。新增证据提交 `f8b11983e5ed11b12e4a6be6d54569237362ea4b` 的 7 个 workflow 全部 success（Privacy Guard 有 push/PR 两条记录）：Privacy Guard、Go parity stage gate、preview qualification、Go CLI catalog、real-root acceptance、production parity release qualification、Test Install。报告与证据已跟随该提交推送；后续只为本段核验记录而产生的文档提交仍需单独查 CI，不能沿用该 SHA 状态。

未合并主线、未打 tag、未发布，也未操作生产 VPS。最终结论仍为 **NO_GO / OPEN**。
