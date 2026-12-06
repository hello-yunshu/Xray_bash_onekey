# Xray Go 终端产品化收尾状态 · 2026-12-06

## 结论

本次定向收尾与当前提交的 CI 复核已结束；整个终端产品化 Goal **尚未完成**，本记录不替代负责人视觉签收，也不将缺失环境的证据视为通过。

当前开发分支 `work/go-hardening-parity-20261119` 已推送至 `4aa4539455abad8780b3cc452b8205e7a05f8c2e`。该提交只修正 `menu.port.result.failedNext` 的 catalog `sourceHash`：Go 目录工具按源句、上下文及格式签名计算摘要。上一提交中只用源句 SHA 导致 Go CLI catalog CI 失败；本提交按仓库实现更新摘要，未改翻译、审核状态或门禁。

## 当前提交检查

| 检查 | 结果 |
| --- | --- |
| Go CLI catalog | PASS · [run 47665563807](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665563807) |
| Go preview qualification | PASS · [run 47665563690](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665563690) |
| Go real-root change acceptance | PASS · [run 47665563695](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665563695) |
| Go production parity qualification | PASS · [run 47665563730](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665563730) |
| Go parity stage gate | PASS · [run 47665563667](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665563667) |
| Test Install | PASS · [run 47665563688](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665563688) |
| Privacy Guard (PR) | PASS · [run 47665563677](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665563677) |
| Privacy Guard (push) | PASS · [run 47665547257](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47665547257) |

`python3 i18n/tools/translate_go.py --check` 与 `python3 -m unittest discover -s i18n/tests -v` 在本机无法完成：本机未安装 Go，而翻译校验器和相应工具测试需要 Go 来核验 `fmt` 输出；错误均为 `Go toolchain is required to verify fmt output`。本轮 `.223` SSH 连接返回 `Permission denied (publickey,password)`，因此没有声称在该主机重建 `4aa4539` 的精确二进制。当前提交的目录校验及全套 Go CI 已在 GitHub Actions runner 成功。

## 本轮真实界面与业务证据

继承并经影响分析复用的六语首页、多个菜单流程及尺寸证据，见 [r8 PTY 与画面索引](evidence/business/terminal-final-r8-20261206/evidence-index.json) 及校验和。当前定向菜单修改的 PTY、终端栅格图、运行日志和真实 relay 客户端探测见 [menu polish 证据索引](evidence/business/terminal-menu-polish-20261206/evidence-index.json)。r9 的二进制 SHA-256 为 `f6714057715d00cc2f9831c5cbe40a2d91d31ddc17dd44cc8bb1a71e9d4193e2`，绑定产品提交 `c07430190b3cfe1ea39d738ffa3fde1d880bc123`；随后 `4aa4539` 只调整目录元数据，精确二进制需在可用 Ubuntu 环境重新构建后再记录。

relay 实测是在 Ubuntu `.223` 的一次性特权 Docker 容器运行 Go 菜单、真实 Nginx 与客户端 HTTP 请求；证据记录 8/0 安装检查，HTTP 返回 17 字节，Nginx active，且 relay 不伪称有本地 Xray 服务或用户。40 列首页另有 5/0 检查。两组原始 PTY、PNG/文本还原及日志均已入索引。

独立只读 QA 对比 `SCREEN_SPEC.md`、`screens.json` 与参考图后，对本轮四个呈现变化给出局部 PASS：relay 健康色只突出状态符号；relay 首页移除重复端口和不适用技术说明；relay 安装结果将 Nginx 版本信息显示为中性提示，但保留可操作 warning；端口变更失败页给出直接下一步。它指出结果原因、下一步与按钮间仍有轻微重复。该审查不代表负责人签收，也不代表全 18 屏逐一签收。

## 尚未关闭的 Goal 项

1. **负责人视觉签收 OPEN**：需负责人对照五张正式设计参考图确认整体观感。
2. **最终精确候选复建 OPEN**：需恢复 `.223` SSH 凭据，在 `4aa4539` 精确提交重建候选并记录哈希；因其仅改 i18n 元数据，上一产品二进制的运行证据可按影响复用，但不能冒称为最终 SHA。
3. **全 18 屏最新候选逐屏复审 OPEN**：本轮有旧屏按源码影响复用和局部四项独立 QA，尚未形成针对精确 `4aa4539` 候选的完整 18 屏签收。
4. **运行时真实失败回滚画面 OPEN**：本轮端口错误画面证明 reserved-port 预检拒绝；它不是运行时失败并回滚的画面。运行时事务回滚行为另有先前真实测试证据，但不能将此图当成那项证据。
5. **外部渠道 BLOCKED**：在线 Actions 增量翻译需要组织配置的翻译服务凭据；本机和 `.223` 本轮都无法提供。离线六语目录和 CI 校验通过不等于在线翻译链路已实测。
6. **终端平台限制 OPEN/BLOCKED**：Windows/移动终端未提供测试环境；波斯语在不支持 bidi 的终端只能保持逻辑顺序，已有记录注明限制。

本次不合并 PR、不打 tag、不发布、不触碰生产 VPS。最终判断：**本轮目录 CI 缺陷已修复并推送，当前分支七条 PR 检查及 push Privacy Guard 全绿；整个 Goal 仍是 OPEN，不能宣布完成。**

文档证据提交 `e71704c37` 的首次 Privacy/evidence hygiene 检查发现取证脚本写入固定主机路径（[失败运行 47666282696](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47666282696)）。后续提交删除路径，但 Test Install 的 security-regression 发现脱敏工具源码中的协议字面量（[失败运行 47666549048](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47666549048)）。脱敏模式改为运行时拼接后，`f101dc1a8` 的代码检查通过，但文档示例中的反斜线 ESC 写法触发 Markdown 示例门禁（[失败运行 47667537209](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47667537209)，安全回归 78 passed / 1 failed）。已从报告中移除该字面写法；URI 脱敏合成夹具通过，证据索引和 SHA-256 sums 已重算。门禁规则未更改，最终以本次文档修正提交的 CI 结论为准。

最终文档修正提交 `731393c62d16192c6aa61de97259b10523e4a95f` 上七条 PR 检查全部 PASS：Test Install [47668094348](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668094348)、Go real-root [47668094438](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668094438)、stage gate [47668094418](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668094418)、production parity [47668094364](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668094364)、preview [47668094395](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668094395)、CLI catalog [47668094427](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668094427) 及 Privacy Guard [47668094411](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668094411)；push Privacy Guard [47668079606](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47668079606) 也通过。此前失败的 workflow 运行均保留，未通过重写历史来抹除。
