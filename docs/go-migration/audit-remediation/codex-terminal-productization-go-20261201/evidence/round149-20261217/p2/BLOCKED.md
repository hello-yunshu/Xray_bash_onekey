# P2 资源盘点与 BLOCKED / NOT_RUN 清单（Round149 云端）

- 日期：2026-12-17
- 云端能力：无 Docker/Podman、无 root、无 systemd、无 KVM/VM、无 SSH 跳板、无域名/公共 CA、无翻译 API 凭据；有 GitHub 凭据（可推送授权分支、读取 Actions）。
- 结论：P2 业务与外部终端项**未执行**，不得记为 PASS；整体保持 **NO_GO / OPEN**。

| P2 项 | 状态 | 阻断原因 | 需要的资源 |
|---|---|---|---|
| P2-A1 迁移/secondary 真实部署 | BLOCKED | 需要一次性双节点/双用户 TLS+WS 与 systemd | Docker + root + systemd + 两次性节点 |
| P2-A2 公开端口/其他传输拓扑 | BLOCKED | 需要真实 Nginx/Xray 与客户端数据面 | Docker + root + 真实客户端 |
| P2-A3 公共 ACME/DNS-01/EAB | BLOCKED | 无域名、无 DNS API、无受信 CA/EAB 凭据 | 域名 + DNS API + CA 账户 |
| P2-A4 BBR/TCP apply/rollback/persistence | BLOCKED | 无支持 `net.core.default_qdisc` 的可写 VM；容器/非 root 只能证明 unsupported | KVM/VM + root |
| P2-A5 可信签名正向组件更新 | BLOCKED | 无受控 manifest、无高于测试夹具的可信签名制品 | 受控制品库 + 签名密钥持有者 |
| P2-A6 中断恢复（SIGKILL/锁冲突/ENOSPC） | NOT_RUN | 需要一次性可注入故障的 root 容器与真实事务 | Docker + root |
| P2-A7 relay verdict 回写真实转发 | BLOCKED | 需要真实 relay + 后端 + 客户端 | Docker + root + 客户端 |
| P2-B1 Windows Terminal/ConPTY | NOT_TESTED | 无 Windows 环境 | Windows 主机 |
| P2-B2 真实手机 SSH/物理终端 | NOT_TESTED | 无设备 | 手机/物理终端 |
| P2-B3 波斯语原生 shaping/bidi | NOT_TESTED | 需要原生 RTL 终端；VT 网格重建不能证明 | 原生波斯语终端/系统 |
| P2-B4 18 屏最终 owner 视觉签收 | NOT_RUN / NO_GO | 只能由 owner 明确接受；云端最多 `READY_FOR_OWNER_VISUAL_REVIEW` | 产品 owner |
| P2-C OPS 账本重签 | NOT_RUN | 不重签 OPS-14/27；34 OPS 分母保持 | 主 Agent / owner |
| P1-C 在线翻译 Actions | CANCELLED_BY_OWNER | 2026-12-18 用户停用 `Update Translations` 自动化及自动分支/PR；原记录为 BLOCKED_NO_CREDENTIALS，现不再作为门禁 | 无（按需人工翻译） |

## 本轮可交付的替代验证

- P0-B：在**合成 TLS sandbox root** 上用真实二进制捕获 6 语 × 40/80（含 en/fr 120）首页证书单复数；明确标注不是实机节点。
- P1-A：在**合成 sandbox root** 上完成 14 个真实 PTY 信号/取消用例 + 4 个非交互用例；全部 0 沙箱写入。
- P1-B：只读索引历史 Bash/Go 七类对照，不把历史候选 PASS 转移到当前 SHA。
- P1-C：离线 56 个 i18n 测试、消息扫描、catalog 校验全部通过；在线项明确 BLOCKED。

## 不得突破的边界

不合并 `main`、不打 tag、不发布、不操作生产 VPS；不降低门禁、不伪造 rc/截图/客户端数据面；不把 skipped/queued/NOT_RUN 写成 PASS；不自行批准 OPS 或 owner 视觉签收。
