# 第十六轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 继续 NO_GO / OPEN。** 本轮修复了 Go Xray/Nginx 手动组件更新通道的两个确认问题：Go manager release manifest 与组件 manifest 被混用；组件 manifest 缺少 Ed25519 签名门禁。新的 Go CLI 使用独立组件通道配置，组件 manifest 在读取/更新前必须验签。该增量通过目标 race/vet、i18n、F13 和真实 Xray 安全事务验证，但没有完成 Bash writer handoff。

D2-07 端口变更仍受 Bash-owned 配置 Guard 阻止。Bash 的 Xray/Nginx 定时更新与证书 cron 仍是现有 writer；Go scheduler 尚无经过实测的组件升级与证书所有权交接。没有删除旧 writer 或放松 Guard。D2-08 固定历史 Bash 活动服务恢复对照、D2-13 正向安全 Bash 更新/Go 同任务 apply、D2-14 Bash-owned 同根证书 handoff 及外部终端/在线翻译缺口仍在。

## 本轮完成

- `internal/componentupdate.LoadManifest` 先调用现有 Ed25519 验签器，再解析和处理 manifest。新增无签名、篡改签名、合法签名、schema 负例；并更新组件与 CLI 测试夹具使用一次性签名密钥。
- 新增 `update component status` 与 `update component configure --manifest-url URL`，并持久化独立组件 URL。菜单从组件通道读取 manifest，不再读取 Go manager channel。通道配置沿用 HTTPS/loopback URL 策略、路径安全检查及原子写入。普通菜单用户仍看到六语指导，不需填写底层验证器路径。
- 六语提示源文和译文更新，离线 catalog checker 验证 646 个 key。
- Go 1.27.4 pinned container 构建 `idleleo`，SHA-256 `c3ee3259da81a4a309e6d7ac7ecf709c91db3e286e42e7d882acdbc534820aaf`。`internal/componentupdate`、`internal/release`、`internal/cli` 的 race tests、相同包 `go vet`、i18n 目录检查通过。详细输出见 [构建与回归日志](evidence/business/go-component-signed-channel-20261207/build/build-test-vet-i18n.log)。
- 最终 F13 在一次性 Xray Docker 容器以 root 运行，真实 Nginx `-t` 与 signed component manifest：**60 PASS / 0 FAIL**。另一个真实 Xray 26.11.9 容器经 Go 候选处理签名 manifest，Xray `run -test` 成功；旧/新/备份二进制摘要相同。篡改版本字段后的 manifest 被拒绝，二进制 SHA 不变，备份数不增加。
- `update component configure/status` 在 Docker sandbox root 中实跑：初始 `configured=false`，配置后 `configured=true`，文件 mode `0640`。menu 单测确认即使 Go manager channel 已配置，组件菜单仍只查自己的组件 channel。

## 测试边界与失败记录

- 真实 Xray 运行验证的是 26.11.9 **同版本 reinstall**，不是更高版本的上游升级；F13 shim 场景覆盖版本升级/降级、digest/size、回滚，但不等同真实上游发布验证。
- 组件 URL 与 Go manager URL 独立，签名验证复用了现有 Go release 公钥。没有独立组件 key rotation、可信线上组件发布流水线或 scheduler writer handoff 的证据。
- 第一轮真实 Xray 健康检查因夹具 JSON 多余转义而失败；更新事务执行回滚。修正夹具后真实 Xray config test 通过。第一次 F13 非 root 环境因根写审计目录权限不足产生 52/5，不计为产品通过；改在一次性 Docker root 环境取得有效 60/0。失败日志与最终通过日志均在 evidence package 中区分保存。

## 当前剩余事项

1. D2-07：为 Xray/Nginx 和证书 cron 建立并实测 Go 等价 writer、序列化、所有权迁移/回滚及 Bash-owned 同根过渡；之后才可评估 Guard 或 cron 变更。端口变更目前仍 BLOCKED。
2. D2-08：冻结历史 Bash 活跃服务恢复失败与当前分支 Bash 修复还缺契约要求的固定版本比较闭合。
3. D2-13：没有安全的上游新 Xray 版本，Bash 正向 update/apply 及 Bash/Go 同任务对照未完成。
4. D2-14：Go-owned Xray-only 证书状态/清理虽已过，但 Bash-owned root 同根 handoff 和清理对照仍缺。
5. Actions 在线翻译凭据、真实 RTL bidi 终端、Windows/手机终端覆盖等外部项保持 OPEN/BLOCKED。

完整承继账本见[第十六轮验收账本](acceptance-ledger-round16-20261207.md)。新增组件通道证据、真实运行日志、签名 manifest、公钥、构建摘要和复验脚本见 [signed component channel evidence](evidence/business/go-component-signed-channel-20261207/README.md)；文件 SHA-256 索引见 [round16 evidence index](evidence-index-round16-20261207.json)。

## 边界

工作基于授权分支 `work/go-hardening-parity-20261119`，开始前本地/远程分支 HEAD 为 `087ab24cc685405965eebf91c4b3ee32e9ca8d8e`。构建与 Docker 均在 Ubuntu `.223`；目标均为一次性 sandbox/container。没有合并主线、打 tag、正式发布、改写 Ubuntu 宿主 Xray/Nginx 或操作生产 VPS。产品与证据增量已提交并推送；在精确提交 `1d77766e00ef5a97c2c5acae1e19b4f7c929a7e9` 上，GitHub Privacy Guard run `47795182793` 已成功。该次 push 查询仅返回 Privacy Guard，未触发其他状态检查；这不代表 release/PR 专属工作流已运行。结果摘要见证据包 `build/ci-product-commit.json`。
