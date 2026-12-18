# Round27：最终状态复核与证据更正

日期：2026-12-09
分支：`work/go-hardening-parity-20261119`
复核提交：`cbb42e81ace3487a4c40bdb3de3ff2ff4204797d`
整体结论：**NO_GO / OPEN**。本轮处理证据错误和 CI 分类回归，并更新当前账本；不把单项通过扩大为整份 Goal 通过。

## 字体要求

产品不指定、不打包、不要求安装 CJK 或其他语言专用字体。六种语言均交给宿主终端默认字体与系统原有 fallback。PTY 重建器通过 fontconfig 的 `monospace` 和字符 fallback 选择宿主现有字形；Round22 运行记录明确没有安装 CJK 或其他语言字体包。Round26 的 [`font-policy-check.txt`](evidence/business/cert-writer-handoff-round26-20261209/logs/font-policy-check.txt) 再次记录该策略，产品代码和界面均未增加字体依赖。

## Round26 证据哈希更正

独立对照报告正文、`logs/candidate-binaries.sha256`、`evidence-index.json` 时发现正文中的 `idleleo`/`idleleo-recover` SHA 误留前一候选值。实际运行日志与证据索引一致，正文现已改为：

- `idleleo`: `e35564685361cbffc462dc43f99ae12004e06063f675d180e4a17492f1445155`
- `idleleo-recover`: `cdc0a1f0e22ce01c19c05f443775342b607d36477dacff82b5212b44ef370950`
- Xray fixture: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`

更正后重新计算 evidence index 和 `SHA256SUMS`；逐项校验全部通过。旧报告中的两个 SHA 已明确作废，未作为验收依据。过程记录见 [Round26 attempt notes](evidence/business/cert-writer-handoff-round26-20261209/attempt-notes.md)。

## CLI catalog 回归

提交 `00e6757af` 的 Go CLI catalog workflow 真实失败：`internal/cli/bridge.go` 新增的证书 writer inventory 字段未加入 `i18n/go/user_messages.json` 原始输出分类。检查器报告四个位置：audit 与 summary 的两种库存行，以及两处使用的同一 blocker 格式。

提交 `cbb42e81a` 为三个唯一格式增加有理由的 `machine` 分类；没有删除扫描器、跳过门禁、改测试断言或改产品输出。Python source scan 与 JSON 语法检查通过。当前提交 `cbb42e81a` 的 Go CLI catalog workflow `48189404959` 成功，验证任务通过。修复前的失败 `48189074063` 保留为真实失败记录，不被覆盖。

当前提交的七项工作流均完成且成功：

| 工作流 | Run ID |
|---|---:|
| Go preview qualification | `48189404971` |
| Privacy Guard | `48189405016` |
| Go CLI catalog | `48189404959` |
| Go parity stage gate | `48189405080` |
| Go real-root change acceptance | `48189405145` |
| Go production parity release qualification | `48189404892` |
| Test Install | `48189404898` |

另一个 PR 事件触发的 Privacy Guard `48189374943` 也成功。Test Install 工作流结论为 success；其未适用的 `release-candidate-gate` 与 `generate-review-artifact` 被跳过。以上 CI 是当前提交证据，不代表仍未执行的真实 D2-07/D2-13 业务路径已通过。

本机没有 Go 可执行文件；直接运行 Python i18n 单测因其 Go `fmt` 验证 helper 缺失而失败。当前开发环境连接 Ubuntu `.223` 返回 `Permission denied (publickey,password)`，因此本轮没有在本机安装 Go，也没有本机 Docker 验证；本次 catalog 全门禁由 GitHub Actions 上的 Go/Python 工具链实际运行。Round26 的完整 Go 与真实 Docker 证书 E2E 是此前在 Ubuntu 容器中完成，见其原始日志。

## 最新单项状态

- **D2-14 证书 writer handoff：PASS。** Round26 在一次性 Ubuntu Docker/Xray/Nginx/Pebble root 上将真实 `acme.sh` 账户交接给 Go；实际 Go HTTP-01 续期后证书 serial/fingerprint 改变，TLS 与经过 Xray/Nginx 的真实客户端请求成功。详情见 [Round26报告](evidence/business/cert-writer-handoff-round26-20261209/report-round26-20261209.md)。协作写入者保护不代表抵御不遵守锁的恶意 root 的内核级原子 unlink 保护，报告已保留该威胁边界。
- **D2-07 定时组件更新 handoff：BLOCKED / OPEN。** 当前 scheduler 的 auto-update 只更新 Go 管理器；scheduler 未调用 `componentupdate.ApplyWithLock`，也没有 Xray/Nginx 组件更新 job、失败/重试语义或可回滚 `auto_update.sh` cron handoff 的真实系统验收。更关键的是唯一主契约 §70 明确禁止未经用户授权自动更新；本轮未收到授权去改变该默认，因此不能擅自把 Bash cron 转交给自动 `apply`。未来必须先有明确的产品授权/契约，再补 opt-in 与失败保护并实测。独立审计指出，缺口是功能与安全闭环，不是单纯缺测试。详见源码 `internal/schedule/schedule.go`、`internal/componentupdate/update.go` 及本报告之外的历史验收 ledger。
- **D2-13 正向组件更新：PARTIAL / BLOCKED。** 已有签名更新通道、真实降级拒绝和同版本 reinstall；缺少高于测试夹具且来源/签名可信的上游组件制品，以及 Bash/Go 同任务 apply 的正向对照和客户端验证。不能以重装同版本或测试自签名包冒充上游升级。
- **环境/平台项仍 OPEN/BLOCKED。** 在线 Actions 增量翻译缺少所需凭据/受保护 workflow 条件；无 bidi 终端中的波斯语顺序、Windows/PuTTY 与移动端 SSH 未取得真实环境证据。没有将渲染图片、CI 或代码检查冒充这些平台证据。

## 提交与边界

修复和 Round26 证据已推送到授权开发分支。当前开发分支保持独立；未合并主线、未打 tag、未发布、未操作生产 VPS。仓库未找到 `AGENTS.md`；该流程文件缺失应继续列入流程缺口，不用自动生成文件掩盖原始状态。

由于 D2-07、D2-13 与外部平台/密钥项未关闭，本轮不能给出整体 GO，也不满足 Goal 完成条件。
