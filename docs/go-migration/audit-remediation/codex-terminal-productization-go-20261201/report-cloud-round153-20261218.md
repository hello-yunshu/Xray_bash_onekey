# Round153 云端报告：TCG 实机模拟、真实 systemd 节点与分轮计划

- 日期：2026-12-18
- 授权分支：`work/go-hardening-parity-20261119`
- 前序 HEAD：`71777ccbd`，真实 CI **30 success / 2 skipped / 0 failure**（skipped 不计 PASS）
- 产品代码：`8c36c7794`；候选二进制 `idleleo-r152-clean` / `c3ee155f…8260ec`
- 总体状态：**NO_GO / OPEN，RELEASE_AUTHORIZED=NO**

## 1. CI

`71777ccbd` 已完成：32 checks = 30 success / 2 skipped（`release-candidate-gate`、`generate-review-artifact`）/ 0 failure。本轮产品源码未变。

## 2. 实机模拟（本轮核心）

在无 KVM、无 `CAP_SYS_ADMIN`、宿主 PID 1 非 systemd 的沙箱中，用 **QEMU TCG 全模拟**启动 Debian 13：

- 官方云镜像 `debian-13-genericcloud-amd64.qcow2`，SHA512 与官方 `SHA512SUMS` **完全一致**；
- 40 秒内 SSH 就绪，`pid1=systemd`、`system_state=running`、`virt=qemu`；
- 真实安装 Xray 26.11.9（官方 zip，SHA256 与 dgst 一致），`xray.service active/enabled`，`*:443` 监听；
- `status` 返回 `installed=true`、`source=systemctl`、`matchesMetadata=true`；`doctor` 六语 `fail=0`，`evidence-level=FILE_AND_SERVICE`；
- 真实事务：用户添加 **COMMITTED**；端口 443→8443→443 两次 **COMMITTED**；错误 `--service` 触发 **ROLLED_BACK**（`serviceExit=2`、监听保持 443）；
- 真实备份：create/verify/restore 全部 rc=0，恢复后 systemd 重启、服务仍 active。

分类：**`EMULATED_SYSTEMD_HOST`**。没有公共 CA、没有真实域名、没有客户端 VLESS 会话，不能写成真实 VPS 或 owner 验收。

## 3. 未完成项与原因

- **P0-B TLS+WS 六语首页**：对已装 Reality 节点再次 `xray install --mode tls --transport ws` 返回 rc=0 但模式仍为 reality；需先卸载或新建 VM 后重装，本轮未继续。
- **六语 PTY 首页**：`script`/`ssh -tt` 在嵌套 sudo 下仍被判"未检测到 TTY"，捕获失败，已删无效文件并记 NOT_RUN；六语 CLI 输出有效。
- 客户端数据面、公共 ACME、BBR、中断恢复、secondary、原生终端/owner 视觉：仍缺资源或人工验收。

## 4. 分轮计划（已写入 `plan-round154-20261218.md`）

- **Round154（纯沙箱）**：P1-A 端口/备份阶段信号；P1-C 写操作成功结果页；P1-B 更新预检与证书所有权预览；交付文档第一批。
- **Round155（纯沙箱）**：D3 负例补齐、最终候选显示矩阵、P2-C impact map、18 屏初审、READY_FOR_OWNER_VISUAL_REVIEW 包。
- **Round156**：VM 内 TLS+WS 重装与 P0-B 六语首页、事务阶段信号、服务/日志、更新；**Round157**：端口拓扑与签名更新（D2-07/13）；**Round158**：ACME/BBR/中断恢复/secondary；**Round159**：owner 签收与 OPS 重签。
- 估计：纯沙箱再 **2 轮**可清空 [S]；资源就绪后 **+3 轮**业务与拓扑、**+1 轮**验收，合计约 **6 轮**；若只授予单台 VM + 一个签名 manifest，可压到 **4 轮**。

## 5. 状态

- 未合并 main、未打 tag、未发布、未接触生产 VPS。
- **NO_GO / OPEN；RELEASE_AUTHORIZED=NO**。
- 下一动作（需授权）：Round154 沙箱项 + VM 内 TLS+WS 重装（本轮 VM 可复用或重建）。
