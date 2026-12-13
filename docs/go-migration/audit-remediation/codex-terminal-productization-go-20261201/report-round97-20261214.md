# Round97：Xray 卸载结果与清理警告真实性

日期：2026-12-14。

产品提交：`fef5de325208ee618db00487269dc3b59c9ed7ed`，文案收窄 `1b5ed87f52237be2af3007eeb5110cb996a2561b`。`r97c` 候选 SHA-256 `0fec840f01e2435fc3e1a602549f206022197a796ede58c3d82d779a5e65bc51`；最终仅一条配置保留说明的译文变化，产品逻辑与 `r97c` 相同。catalog **1,342**。

**工作包结论：卸载不再把原始命令输出当结果；core 不再静默忽略 Xray 清理失败，菜单区分完整报告与仍需核实的清理状态。整体 Goal 仍 NO_GO / OPEN。**

## 实际改动

- `6 → 5` 卸载流程保留原有安装状态预检、影响说明和默认取消，执行改为 typed JSON 捕获与分页结果页。
- 报告显示实际 `removed` 数量、服务停止/禁用布尔值和 `configPreserved`；缺少必要字段、空输出、坏 JSON 或非零退出不会显示成功。
- 有 warnings 时使用警告层级并明确“不是已验证的完整卸载”；只有 `configPreserved=true` 才显示配置保留说明，且不声称删除或保留所有用户数据。
- 未知 warning 统一隐藏主机特定细节；固定的 stop/disable/unit/component/purge 警告映射为六语下一步。
- `deploy.Uninstall` 此前忽略 Xray stop/disable、unit、二进制和 metadata 的部分错误；现在这些失败进入 `Warnings`。purge 的 `RemoveAll` 失败也不再静默。普通文本 CLI 同步输出 warnings，JSON 结构不变。
- 新增所有注册菜单动作的六语标签审计测试，当前全部通过。

## 验证与审查

- `r97c` 全量 `go test ./...`、vet、CLI+deploy race、1,342 catalog 通过。首次全量因 `.223` 空闲磁盘 959 MiB 低于 1 GiB 门禁失败；清理可重建候选后重跑通过，未降低阈值。
- 独立审查首轮指出“部分删除失败仍绿色成功”、warning IP 泄漏和 context 丢失；修复后复核又发现 purge 同类静默错误及普通 CLI 隐藏 warnings，均已修复。最终范围限定为 keep-config 菜单及直接相关卸载真实性，不把审查记录扩大为全菜单通过。
- `TestMenuUninstallDefaultsToCancelAcrossLanguages` 与 `TestMenuUninstallUsesSharedCoreAndKeepsConfiguration` 单独 `-v` 通过。后者对 zh/en/fr/fa/ru/ko 实际执行共享 core 的沙箱卸载，核对受管 Xray/Nginx 路径删除及 Xray/Nginx 配置保留。
- 三组 PTY（中文 80×24、法语 40×24、英文 80×24）使用临时测试入口和一次性沙箱 root 真实执行 `menuUninstallTask → deploy.Uninstall`，rc=0，配置保留断言通过。不是 r34 生产节点卸载，也不是完整首页连续导航。
- 新增 core 回归：把 Xray 二进制替换为非空目录，使 `os.Remove` 失败，验证报告包含 incomplete removal warning。
- `fef5de325` 与最终 `1b5ed87f5` 的 7/7 PR + push Privacy Guard 均全部成功，见 `ci-product-head.json`。

## 未关闭

- 未对真实 r34/r55 执行 Xray 卸载，也未覆盖真实 systemd 停止/禁用失败、Nginx 卸载错误、purge 数据删除或重装恢复。
- 六语 PTY 只拍了 zh/fr/en 三组；六语完整矩阵、其他原始报告、18 屏 owner、secondary、全拓扑、旧会话、原生终端、在线翻译和 OPS 继续 OPEN。

整体 **NO_GO / OPEN**。
