# 09 — 可靠性与安全工程审计

证据来源：`work/agents/def/report.md`、`work/agents/def/findings.json`、`work/evidence/sec01-live-verification.log`、`work/agents/def/evidence/`。

## 1. 上轮重点遗留项收口复核

| 项 | 本轮证据 | 结论 |
|---|---|---|
| **SEC-01** 外部 Nginx 清单 Ed25519 验签 | 源码：`nginx.FetchManifest` 与缓存读取均调用 `release.VerifyManifest`，缺签名/错格式/长度不是 64B/公钥不符/篡改全部 fail-closed；env 覆盖仅测试/break-glass。Main 实测下载外部仓库最新 `v2026.12.22.7918` 的 `release-manifest.json`（sha256 `881ab520…`），`scripts/preflight_manifest_signature.sh ... internal/release/signature.go` 输出 `manifest carries a valid ed25519 signature`、rc=0；清单 digest 与发布 `SHA256SUMS` 一致（`sec01-live-verification.log`） | 产品侧与当前线上 release 均通过；持续签名流水线属外部未知（DEF-F-001，P1 外部验证门禁） |
| **G08** 分享/Clash 落盘 | `shareinfo.go` 原子写（temp+fsync+rename+0600）、多入站/去重/告警保留。发现 user 变更路径吞掉落盘错误，已由 `f93a185ec` 统一 `refreshShareInfo` 警告并在 `8f51de4c4` 通过 i18n；新增失败注入回归 `TestUserAddReportsShareInfoWriteFailure` | 代码缺陷已修；真实多入站主机落盘路径仍 UNVERIFIED |
| **N02** Nginx 更新三层回滚 | `componentupdate/update.go:536-634`：layer1 本地备份恢复+健康/重启→layer2 Nginx `tested_version` 验签清单→layer3 fail-closed 停服保留诊断与备份；返回 RollbackLayer/Diagnostics | 代码层闭合；真实 systemd 重启故障注入 UNVERIFIED |
| **W03** 按组件持久失败记录 | `schedule/failures.go` 按组件+版本+清单身份持久化、抑制、清除，status/CLI 展示；`ab4b9d7e3` 修复上层把 failed 覆盖成 degraded 的缺陷，回归测试通过 | 代码层闭合；真实定时器失败-重试链路 UNVERIFIED |

## 2. 权限、敏感信息与执行边界

- 运行配置、备份归档、分享文件均 0600；事务 journal/失败记录 0640；恢复强制 0600。
- 外部命令层无 shell、固定 PATH、超时 + WaitDelay、环境清洗、输出正则脱敏（私钥/URI/token/UUID/bearer/EAB/TSIG 等）；审计轨迹仅留参数名和全 argv 指纹。
- 备份拒绝逃逸/链接/设备；Nginx 片段写路径/名称校验、`nginx -t` 与 reload 回滚。
- 自定义证书 fail-closed：未标记的已有证书对在非 `--takeover` 下拒绝覆盖，Renew 走同一 Issue 保护。
- 未发现远程可利用 RCE、默认配置注入、明文密钥落盘或不可恢复写坏配置；P0=0，已复现 P1=0。

## 3. 可靠性与外部门禁

- **DEF-F-001（P1，外部）**：当前沙箱无法验证外部 Nginx 仓库未来持续产出有效签名清单；本轮已实测当前最新 release 有效，风险降为持续运维验证。真实签名的生产私钥本轮未接触。
- **DEF-D-001（P1，外部）**：真实 root/systemd 全新安装、开机自启、真实 Xray/Nginx 进程与通信未在本沙箱执行（无 root/systemd/Docker/真实 xray）。
- **DEF-D-002（P1，外部）**：真实公网 ACME（HTTP-01/DNS-01/EAB）未实测；本地仿真/单测只证明代码路径。
- 其余 P2/P3：备份恢复叠加清理面有限（DEF-E-003）；测试端口不密闭（DEF-F-002）；源码回退版本 0.2.0-phase04（DEF-F-003）；无新增严重安全缺陷。