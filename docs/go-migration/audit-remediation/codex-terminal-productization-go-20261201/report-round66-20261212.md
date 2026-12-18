# Round66：真实 relay 安装、编辑与转发；balance 范围核对

日期：2026-12-12。候选 `r65`，SHA-256 `212f2cf9…f2a0`。

**relay 单机安装/编辑/恢复通过；balance 仅完成核心定向测试与前置拒绝验证，完整两后端实机仍开放。整体 Goal 继续 NO_GO / OPEN。**

## Relay 真实验证

独立一次性容器 `idleleo-r66-relay`（`idleleo-e2e:24.04`，systemd），未改动现有 Reality/WS 节点：

1. 首页 `R` 进入 relay 安装，上游 `127.0.0.1:19443`、监听 `18443`，明确确认后由既有 Go 安装核心完成。
2. 初始检查 **8/8 PASS**：metadata、Nginx active、Xray inactive、18443 监听、无本地 Xray 配置、status JSON、真实客户端取得 `relay-backend-ok`、流量采样明确不适用。
3. 通过 `3 → B/A 全部任务中的 Edit relay target` 页面，将后端改为 `127.0.0.1:19444`、监听改为 `18444`。结果显示 `Relay updated` 与 `nginx verified=true`。
4. 编辑后立即真实请求 `18444`，返回 `relay-backend-second`；配置为 `listen 18444` / `proxy_pass 127.0.0.1:19444`，Nginx active。
5. 再通过同一菜单恢复 `18443→19443`，真实请求重新返回 `relay-backend-ok`，最终仅监听 18443。

证据：`evidence/round66-20261212/install/`、`edit-pty/`、`rendered/`、`final-state/` 与 `summary.json`。

### 状态感知限制

relay 首页在真实 curl 已成功后仍显示 `Forwarding: unverified (needs a real client check)`。这是因为首页读取的是持久化 relay 状态，而本次外部 curl 没有写入探针 verdict。它避免夸大，但也意味着“外部验证成功后首页自动转为已验证”尚未实现。本轮不把该首页标为动态已验证 PASS。

## Balance 范围与证据

`xray balance` 管理的是 reality-balance primary 或受管 TLS 前端的 Nginx upstream，不是单机 relay，也不是普通 Reality 节点。

- 在普通 Reality 副本执行 `xray balance list --upstream reality --json`，被明确拒绝：`cannot confirm this is a reality-balance primary … reinstall with --mode reality-balance --role primary`，未修改配置。
- `internal/deploy` 的 12 个 `TestBalance*` 全部通过，覆盖 unmanaged/secondary 拒绝、逐 host 文件、非法输入、重复 host、nginx 失败回滚、探测失败零写入、删除最后/本地后端保护与 TLS upstream gate。
- 完整 `run_balance_container.sh` 所需 `idleleo-a2-bash:24.04` 镜像在 `.223` 不存在；本轮没有伪造 reality-balance primary 元数据或声称两后端 Nginx 数据面通过。

因此 balance 的结论是 **CORE_TESTS_PASS_PREREQUISITE_GATE_PASS; FULL_PTY_TWO_BACKEND_E2E_OPEN**。这与 relay 的真实转发 PASS 分开记账。

## 未关闭

reality-balance primary/secondary 安装、菜单 list/add/remove 的真实 PTY、两后端轮询、未知 SNI/非 TLS 隔离、真实客户端与配置恢复仍需完整环境复验。relay 首页探针状态回写、Reality/TLS 其他传输和全拓扑也未由本轮关闭。
