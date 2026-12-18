# Go 组件更新签名通道复核 · 2026-12-07

## 判定

**Go 手动 Xray/Nginx 组件通道：新增实现通过定向回归；D2-07 和整体验收仍未通过。** 组件 manifest 现在必须通过 Ed25519 校验，菜单读取单独配置的组件通道，不再把 Go 管理器自身的 release manifest URL 错当成 Xray/Nginx manifest。签名失败发生在下载/写入之前。

本改动没有接管 Bash 的 Xray/Nginx 定时更新，也没有切换 Bash 的证书续期任务；旧 cron 与 Bash-owned 配置的 Guard 继续保留。当前 Go 定时 `auto-update` 仍只更新 Go 管理器。这些写者 handoff 和同一 Bash-owned root 的迁移/回滚未验收，因此不应移除 Bash writer 或放宽所有权拒写。

## 产品改动

- `internal/componentupdate.LoadManifest` 在解析组件记录前调用现有 release Ed25519 验证器；漏签名、签名错误和内容被改动的 manifest 均 fail-closed。
- 新增独立的组件通道配置 `idleleo update component configure --manifest-url URL` 和只读 `idleleo update component status`。菜单改从该配置读取组件 manifest；manager self-update channel 不再复用。
- 通道写入采用同目录临时文件、`fsync`、rename 和目录 `fsync`，权限 `0640`，并沿用安全 URL 校验和 `host.Paths` 路径检查。
- 组件菜单六语提示说明了组件通道缺失状态和配置命令。离线目录校验通过，646 条目有效。

签名验证复用了现有 `release.VerifyManifest` trust anchor：**通道 URL 分开，公钥轮换和线上组件签名发布流程尚未独立配置/证明**。不要把本次测试 key 当生产凭据。用户私钥未进入 evidence；所有运行签名 key 均为临时密钥，测试后销毁。

## 运行证据

| 验证 | 结果 | 证据 |
| --- | --- | --- |
| 构建 | Go 1.27.4，linux/amd64，candidate SHA-256 `c3ee3259da81a4a309e6d7ac7ecf709c91db3e286e42e7d882acdbc534820aaf` | `build/` |
| race 回归 | `internal/componentupdate`、`internal/release`、`internal/cli` 通过 | `build/build-test-vet-i18n.log` |
| vet + 六语目录 | `go vet` 通过；646 条目验证通过 | 同上 |
| 真实 F13 feature/容器矩阵 | 真实候选 Go 二进制、隔离 root、真实 Nginx `-t`；60 PASS / 0 FAIL | `f13/run.log`、`commands.log`、`fixture-result.json`、`observed.json` |
| 菜单通道 CLI | 未配置 → HTTPS URL 配置 → status configured=true；文件权限 0640 | `channel-cli/` |
| 实际 Xray | Xray 26.11.9 Docker 镜像；签名 manifest 经 Go 候选读取；真实 Xray 配置健康检查通过；候选、安装文件与备份 SHA 相同；sandbox 不重启 systemd | `component/run.log`、`update.json`、`xray-health.log` |
| 投毒拒绝 | 改动已签名 manifest 的版本字段，签名验证拒绝；安装文件 SHA 未变、仅保留此前一份备份 | `component/manifest-tampered.json`、`tampered.err`、`run.log` |

真实 Xray 容器运行的是 26.11.9 相同版本候选，所以动作是 **reinstall**，不是向更高版本升级；它验证了实际 Xray 健康检查、签名验证和备份事务。F13 的隔离 shim 场景覆盖了升级、降级拒绝、digest/size 拒绝及回滚，真实 Nginx 二进制执行 `nginx -t`。因此这批新证据不声称完成真实上游正向升级，也不覆盖服务重启后客户端数据面。

## 失败尝试保留

- `attempts/attempt-invalid-config.log`：第一次真实 Xray 运行因夹具把 JSON 写入为错误转义格式而健康检查失败；更新器触发回滚。修正夹具后重跑成功。该失败不计入 PASS。
- `attempts/f13-nonroot.log`：在 Ubuntu host 非 root 运行时，F13 的真实根写门禁探针因 `/var/log/idleleo` 无权限失败（52 PASS / 5 FAIL）；这不是产品通过证据。随后改在隔离 Docker root 环境运行，才取得有效的 60/0。

早先未安装 Nginx 的一次 fixture precondition 运行也未完成矩阵，不纳入证据结论。最终 F13 使用 `xray-onekey:smoke-20261203-xray26.11.9` 中的真实 `/usr/local/nginx/sbin/nginx`，从隔离 fixture 的 sandbox prefix 调用 `-t`。F13 是 Go feature harness 进程验证，不是终端菜单 PTY 证据；本轮菜单状态文案与分离通道路由另由 `TestMenuComponentUpdateUsesItsOwnSignedChannel`、`TestComponentUpdateChannelCLIStatusAndConfigure` 覆盖，之前已签收的 18 屏视觉证据仍按第十五轮账本引用。

## 重现

在 Ubuntu `.223`，使用任务分支 checkout 的 Go 1.27.4 容器运行定向 race tests、`go vet`、`python3 i18n/tools/translate_go.py --check`。实际 Xray 更新脚本为本目录 `run_signed_xray_update_in_docker.sh`。F13 的原始命令记录在 `f13/commands.log`；结果 `f13/fixture-result.json` 将候选 SHA 与上述构建摘要绑定。

所有 Docker 容器均使用 `--rm`，目标是 sandbox root；没有改写 Ubuntu 宿主 Xray/Nginx、没有移除 cron、没有触碰生产 VPS。

## Round 16 复验补充

最终固定候选以 Go 1.27.4 `CGO_ENABLED=0` 构建，哈希复现为 `c3ee3259da81a4a309e6d7ac7ecf709c91db3e286e42e7d882acdbc534820aaf`；同一源码在 Ubuntu pinned Docker 中再次完成三个包 race、vet 和构建，输出见 `build/build-test-vet-i18n.log`。六语 catalog checker 通过 646 messages，含 Go fmt 验证的实际输出见 `build/i18n-check.log`。

另一次 `CGO_ENABLED=1` candidate (`cf9c6272…`) 的 F13 在修正 PATH 后 60/0；该轮只是复验尝试，不替代固定 c3ee candidate 的原始 F13 60/0。错误参数、Nginx PATH 缺失和工具包装失败的输出均留在 `attempts/`，不计通过。详细时间线见 [`round16-reverification-notes.md`](attempts/round16-reverification-notes.md)。
