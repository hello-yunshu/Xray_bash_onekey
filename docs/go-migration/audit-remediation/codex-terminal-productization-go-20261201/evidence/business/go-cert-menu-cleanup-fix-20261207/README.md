# Go 证书状态与安全清理菜单复核 · 2026-12-07

## 判定

该补充实测证明 Go 在 Xray-only 的 Go-owned 隔离节点上可以真实显示证书状态、续期证书，并从菜单安全清理已签发但未使用的项目证书；不影响正在被调度任务引用的活动证书。它不构成 Bash-owned 安装迁移后的同根对照，因此 D2-14 仍为 PARTIAL，完整 Goal 仍 NO_GO / OPEN。

## 修复前观察

第一次真实运行已完成 Go 安装、Xray Reality 客户端探测和 Pebble HTTP-01 证书签发。dry-run 清理把未使用的 `qa-orphan.crt` / `.key` 保留，并报告缺失的 `/etc/idleleo/conf/nginx` 配置导致扫描不完整；随后 runner 的安全断言以退出码 42 中止，菜单确认和删除均未执行。根因是证书引用扫描无条件 WalkDir 可选的 Nginx 配置树，即使受管 Nginx 根本未安装。

**原始第一次 runner 日志没有留存**：复跑复用了同一 `/tmp` 输出目录，成功复跑覆盖了前次 `inside.log` 和清理计划。此处如实记录该证据保存缺口，不把本段当作单独可复验的原始日志。缺陷定位来自失败时输出和同一真实夹具的安全门拒绝；修复后的同任务重跑及代码回归日志均保留在本目录。

## 产品修复

`internal/deploy/collectCertReferences` 在扫描两个可选 Nginx 配置树前判断其是否存在：当树缺失且受管 Nginx 二进制也不存在时跳过；如果受管 Nginx 已安装，缺失配置仍按原契约 fail-closed。权限/读取错误、存在配置树中的错误 include、变量路径和深层 include 等其他保护逻辑未放宽。增加两个回归：Xray-only 缺少可选 Nginx 树时允许计划删除未使用且所有权可证明的项目证书；受管 Nginx 缺失配置时继续保留证书并给出警告。

## 实际复验

- Ubuntu `.223`；Go 构建镜像 `golang:1.27.4`（固定 digest），一次性 Docker/systemd 节点；Xray `26.11.9`；隔离 Pebble CA，真实 HTTP-01；Go 二进制经 PTY 菜单运行。
- Go targeted regression：6 项 PASS / 0 FAIL，日志见 `logs/go-targeted-regression.log`。
- 修复候选 `idleleo` SHA-256：`c2e8e90814e072af1efe81ab18964b7c759bcb248278e185c6658efbf29dc55e`；`idleleo-recover` SHA-256：`60a5accf141405bd88169270277238693f27c040bb72900f4b4b5efe4e1faf0739`。构建和摘要记录见 `logs/go-build.log`、`logs/candidate-sha256.txt`。
- 扩展后的真实 Phase G / 菜单清理：**52 PASS / 0 FAIL**。它包含真实 HTTP-01 签发与续期、not-due 无改动、CA 不可达时保留旧证书、Pebble 签发未使用孤儿 pair、实际证书状态菜单、dry-run 安全计划、默认 No 取消零写入、显式确认删除孤儿 pair。
- 活动 Xray cert/key 在清理计划里都是 `inUse=true`、`action=keep`；其 SHA 清理前后相同。孤儿 pair 被实际移除；Xray 仍 active。真实 Reality 客户端清理后仍为 curl exit 0、HTTP 301、167 bytes。新续期证书的 TLS 握手由 Pebble 根验证，`Verify return code: 0 (ok)`。
- 实际 PTY 画面转录：`pty/cert-status-after-renewal.screen.log.gz`、`pty/cert-cleanup-default-no.screen.log.gz`、`pty/cert-cleanup-apply.screen.log.gz`。这些 gzip 文件逐字节保留了实际 PTY 捕获输出，可用 `gzip -dc` 解开；它们不是设计图或合成 UI 截图。
- `logs/cleanup-plan-before-menu.json` 展示完整计划；`logs/inside.log`、`logs/summary.json`、`logs/runner-result.txt` 记录真机流程结果；`logs/provenance.txt`、哈希文件绑定候选构建。夹具容器与 Pebble 容器已销毁。

## 范围限制

本次成功实跑使用全新 Go-owned Xray-only 安装；它只覆盖证书状态及 cleanup 菜单行为。没有从 Bash-owned root 执行 Go ownership handoff 后再复验，也没有 Bash 等价清理菜单可做相同删除动作。因此不得关闭 D2-07 或 D2-14，不得宣称 Bash/Go cleanup parity。D2-14 维持 PARTIAL，整体仍 NO_GO。

## Integrity

`SHA256SUMS` covers captured package files except itself and the package index; the round-level `evidence-index-round15-20261207.json` additionally binds this package, report, ledger, and current pointers.
