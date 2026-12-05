# 第四阶段独立复验 · 2026-12-06

候选 `516489b634139546d3db4ceec60de4e48c2478e6`。两份已有 Ubuntu 构建的
`idleleo` 均为 `3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a`，
`idleleo-recover` 均为 `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。

- **PASS · result-partial**。在一次性 Ubuntu 容器安装 TLS/WS 节点，由冻结候选菜单将 Nginx 公网监听由 443 改至 8443。Xray 和 Nginx 均为 active，OpenSSL 对新端口的证书及主机名验证通过。页面显示配置已提交、业务检查未完成，并给出诊断和详情入口。TLS 握手属于独立检查，完整代理转发仍未验证。
- **OPEN · 结果页快捷键范围**。该页显示 `0 Return to node management`，按 `?` 和 `L` 均返回 `Invalid choice`，按 `0` 回到节点菜单。导航前后 Xray 与 Nginx 配置哈希一致。第四阶段报告中“结果页已支持两键”的描述不适用于此页。GOAL 的通用导航规则与 SCREEN_SPEC 的结果页示例有不同覆盖口径，保留该页实际行为，等待负责人裁定结果页是否统一开放两键。
- **复验过程**。第一次运行已取到结果页，但校验脚本误用 Nginx 固定配置文件路径。第二次更正为配置树快照后，因断言误用 `Invalid option` 字样中止。第三次改用真实文案 `Invalid choice`，完整跑完，两次中止均未计入通过。

[还原画面](evidence/business/terminal-round4-independent-20261206/result-partial.png) ·
[证据校验和](evidence/business/terminal-round4-independent-20261206/SHA256SUMS) ·
[Ubuntu 复验脚本](evidence/business/terminal-round4-independent-20261206/recheck.sh)

第四阶段其余裁定与环境缺口见原账本。在线增量翻译的 LibreTranslate 凭据未配置，Windows Terminal 和移动端仍缺可用的实测入口。波斯语已有真实终端连写和行内重排证据，版面镜像待裁定。最终视觉签收仍待负责人完成。
