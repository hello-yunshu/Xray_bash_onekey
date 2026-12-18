# P1-B：D2 固定历史 Bash 与当前 Go 同任务对照索引（Round149 云端）

- 日期：2026-12-17
- 授权分支：`work/go-hardening-parity-20261119`
- 当前产品源码：`3834a40bd`（Round148 之后仅有文档提交；云端 HEAD `7eff6b32`）
- 本次云端二进制：`idleleo-r149`，SHA-256 `4a6b3c5810fa4749d1b15ed10e444b11aadb1a143c4f0cd43c66bae6c95faa1f`（Go 1.27.4 linux/amd64，非 Round148 作者环境的 `2788d9ea…`）
- 整体状态：**NO_GO / OPEN；RELEASE_AUTHORIZED=NO**

## 结论边界

本轮按 `CLOUD-TASKS-ROUND148-20261217.md` P1-B 要求，**先索引已有可信证据，只补缺失项**。云端没有 Docker、root、systemd、一次性 VM 或 SSH 跳板，无法新跑真实 Xray/Nginx 业务对照；因此不新增业务执行证据，也不把历史候选的 PASS 转移到当前候选。

分类口径：

- `HISTORICAL_BASH_PARITY`：冻结历史独立 Bash v3.3.6（`0fa7052e`，`install.sh` blob `6b259f32…`）的真实菜单任务。
- `CURRENT_DUAL_ENTRY`：当前 Bash 入口，可能把任务委托给 Go。
- `GO_INDEPENDENT` / `GO_ONLY`：Go 独立入口的真实执行。
- `BASH_DELEGATES_GO`：当前 Bash 实际调用 Go，不得冒充独立 Bash 对照。

## 七类任务对照

| 类别 | Bash 历史证据 | Go 证据 | 分类与当前判定 | 证据路径 / 缺口 |
|---|---|---|---|---|
| 1. 安装与迁移 | 冻结 Bash v3.3.6 在一次性 Ubuntu 24.04 systemd 容器完成安装，Xray active，配置 test rc0 | Go 迁移 `PREPARED → VALIDATED → COMMITTED`，服务保持 active（候选 `d036074b`） | `HISTORICAL_BASH_PARITY` + `GO_INDEPENDENT`，历史 PASS；当前 SHA **未重跑 → OPEN** | `evidence/business/bash-go-task-comparison-20261207/clean-sequence/README.md`、`logs/task-comparison-clean-summary.json` |
| 2. 添加/移除用户 | Bash 菜单 1→2、2→1，Xray active，config test 0 | Go 菜单 1→2、2→1 均 COMMITTED；添加后真实 Reality 客户端 HTTP 301 / 167 bytes | 历史 PASS；当前 SHA **未重跑 → OPEN**（删除只记录哈希，不宣称与添加前逐字节一致） | 同上；`clean-sequence/go/go-after-restore-client-probe.log` |
| 3. 公开端口 | Bash 菜单 443→8443→443，config test 0、服务 active；**无客户端数据面** | Go 因 Bash-owned `install_config.json` 所有权保护**安全拒绝写入**，端口保持 443、服务 active | `BASH_DELEGATES_GO` 不适用；Go 为安全阻断而非 PASS；**OPEN** | 同上；`clean-sequence/logs/go-port-guard-result.log` |
| 4. 证书 | 历史对照夹具为 Reality/raw，无 TLS 证书 | D2-14 曾把 Bash `acme.sh` 账户安全交接给 Go，真实 HTTP-01 续期后 serial/fingerprint 改变、TLS 与客户端请求成功（Round26，候选上下文非当前 SHA） | `GO_ONLY` 历史 PASS（handoff 范围）；公共 ACME/DNS-01/EAB、当前 SHA 对照 **OPEN** | `evidence/business/cert-writer-handoff-round26-20261209/report-round26-20261209.md` |
| 5. 服务/日志 | 本运行只捕获到 Bash 菜单入口，未执行服务状态/日志动作 | Go 只读显示 Xray active/enabled、Nginx absent/inactive、scheduler timer active，错误日志含启动事件 | Bash 对照 **OPEN**；Go 只读 PASS（历史候选） | `clean-sequence/README.md` |
| 6. 更新 | 未建立安全的 Bash 只读 update check | Go `update check` 报未配置通道，未执行 apply | `GO_ONLY` 只读；D2-07 **BLOCKED/OPEN**，D2-13 **PARTIAL** | `report-round27-final-reconciliation-20261209.md` |
| 7. 备份/恢复 | Bash 菜单创建备份；恢复因 `cp` 无法覆盖运行中 Xray 二进制（Text file busy）只部分完成，配置回到 443、Xray active，**无恢复后客户端探测** | Go 菜单创建 6 文件归档、校验、恢复；恢复后用户数回到 1、Xray active、config test 0，真实 Reality 客户端 HTTP 301 / 167 bytes | `HISTORICAL_BASH_PARITY` 部分 PASS（配置级）；同任务完整对照 **OPEN** | `clean-sequence/README.md`、`clean-sequence/go/go-after-restore-client-probe.log` |

## 未执行项与阻断

1. 当前候选 `3834a40bd` 的 7 类真实业务重跑：**BLOCKED_NO_DOCKER_NO_ROOT_SYSTEMD**。
2. 迁移激活后的 Bash-owned 元数据/cron 安全交接：**OPEN**，需独立设计与授权。
3. D2-07 计划任务接管、D2-13 可信正向组件更新：**BLOCKED/OPEN**，见 Round27 报告。
4. 公共 ACME/DNS-01/EAB：**BLOCKED_NO_DOMAIN_NO_CA**。
5. 旧会话断开时序、完整拓扑、relay verdict 回写：**NOT_RUN / OPEN**。

## 隐私与复用

- 本索引只引用仓库内已脱敏证据，不复制 UUID、私钥、分享 URI、公网 IP 或个人目录。
- 历史候选 `d036074b` 的证据保留原候选 SHA；不得标成 `3834a40bd` 或 `2788d9ea…`。
- 本文件不修改 34 OPS 分母，不重签 OPS-14/27，不宣布 D2 整体通过。
