# Round68：统一 r65 的 18 屏重拍、六语补证与边界复核

日期：2026-12-12。产品候选 `r65`，产品提交 `bbc385cc7`，SHA-256 `212f2cf9…f2a0`。`ed8c81673` 为 Round67 证据提交；本轮没有修改产品代码。

**18 个契约 ID 现已全部有同一 r65 候选的新画面或同 SHA relay 复用，机器几何/文案检查 18/18 通过；这不等于独立设计终审、owner 签收或 Goal GO。**

## 实际执行

1. 在 `idleleo-r49-error-matrix` 真实 Reality/Xray 节点采集健康、40 列窄屏、英文、ASCII、语言、维护、端口预览与取消。
2. 实际停止 Xray 采集故障首页，随后启动并确认 active；配置保持 `49cb9b46…6d64d`，监听 `*:8443`。
3. 在 `idleleo-r43-partial` 完成真实添加/删除流程，采集用户列表、名称输入/自动 UUID 和删除预览；最终配置精确恢复 `6badccfd…84fb`，Xray active、`127.0.0.1:18128`，配置中无临时 r61/r68 用户名残留。
4. Reality 完成 `8443→18445` 并采集成功结果，再经同一菜单恢复 8443。成功页的客户端通过来自该事务的真实菜单探针；本轮没有另跑第二个独立客户端请求。
5. 注入客户端探针失败，采集已验证回滚的 40×24 NO_COLOR 错误页；临时 REJECT 规则已删除。
6. none/ws 完成 `18128→18131` 并采集“已提交、业务检查未完成”的 partial 页，再恢复 18128。
7. 六语 × 80/40 共 12 组、36 个首页/维护/语言帧全部采集，无未解析 `menu.*` 键；36/36 宽度检查通过。正常 `0→0` 退出后无残留。
8. 闲置首页真实 Ctrl-D 有界退出码 0；Ctrl-C 为 130，两者均在 10 秒内退出且无新增容器残留。130 是 SIGINT 常规状态，契约要求有界退出而非必须为 0。
9. 在真实 TLS/WS + Nginx 容器执行 `xray balance list --upstream ws --json` 成功，并经 `3→B→1→2` 采集菜单列表：`127.0.0.1:10000 weight=50`。这是只读 TLS upstream 证据，不是 reality-balance primary 两后端 E2E。
10. 无 TTY、`/dev/null`、单独 `--json`、stdin 管道四种无命令调用均 rc=2，未进入菜单或挂起，stdout 无 ESC；单独 `--json` 的 stdout 为 0。该结果不覆盖所有具体 JSON 机器命令。

## 证据入口

- [18 屏矩阵](design-screen-matrix-round68.json)
- [逐屏来源与适用范围](evidence/round68-20261212/provenance.json)
- [18 屏 PNG 目录](evidence/round68-20261212/screenshots/)
- [机器布局/语义检查](evidence/round68-20261212/gates/layout-semantic-check.json)
- [六语 36 帧检查](evidence/round68-20261212/locales/layout-check.json)
- [最终状态](evidence/round68-20261212/gates/final-state.json)
- [信号结果](evidence/round68-20261212/signals/result.json)
- [非 TTY 入口结果](evidence/round68-20261212/nontty/result.json)
- [WS balance 只读列表](evidence/round68-20261212/balance-ws/cli-list.json)
- [CI](evidence/round68-20261212/ci-ed8c81673.json)

所有 PNG 均由真实 PTY 字节经 VT100/pyte 重建，并使用字符覆盖字体回退；不是 HTML 设计样例，也不是物理终端照片。原始转录、重建文本和图片同时保留。

## 失败、事故与精确边界

- 首批采集两次因宿主机路径与容器路径不一致而未启动菜单；复制并修正为容器内 `/tmp/idleleo-r65` 后才开始有效采集。失败尝试没有执行停止服务或事务。
- 一次远程 Python 改写语法错误，导致首轮用户流程未单独保存名称输入帧；没有把确认页冒充输入页。随后用正确补丁重跑并取得独立首屏。
- Python harness 关闭宿主机侧进程后，部分早期会话在容器内留下闲置菜单进程。发现后仅终止两个一次性节点中精确匹配 `/tmp/idleleo-r65` 的残留，并确认无事务运行；后续正常退出与信号测试无新增残留。该 harness/PTY EOF 行为仍需在每个取消阶段继续验证。
- `xray user list --json` 的尝试输出了通用 CLI 帮助，未计为成功列表命令；最终无临时用户的结论来自精确配置哈希与配置内临时名检查。
- home-new 仍只是空 root 发现，不是全新安装；home-legacy 仍是只读 `shell_version` 夹具，不是真实迁移；home-relay 复用同 SHA 的 Round66 安装后画面，外部 curl 成功不会持久化首页 verdict。
- 六语检查不是完整业务结果页六语笛卡尔矩阵，也不证明原生波斯语 bidi/shaping、Windows/ConPTY 或手机终端。
- balance 的 reality-balance primary/secondary 菜单 add/remove、两后端轮询、未知 SNI/非 TLS 隔离和真实客户端仍未关闭；WS 列表不能替代该范围。
- 最新可见 CI：`ed8c81673` 的 8 个运行全部 success。`af9b82d87` 的 True Fresh Install 曾因 Microsoft apt 源 403 失败并导致 release-gate failure；该历史保留，不删除或改写。

## 结论

本轮把“证据文件存在且跨多个旧候选”推进到“同一 r65 候选统一重拍”，但视觉设计是否达到用户预期仍需独立逐屏结论和 owner 最新接受。整体 Goal 继续 **NO_GO / OPEN**，不得因 18/18 机器检查、CI 全绿或本轮局部业务成功而宣布完成。
