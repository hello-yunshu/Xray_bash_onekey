# 端口结果页定向验收 · 2026-12-06

候选 `42e1203c65671539f74b9dadfff5bf6a6d6f6b6a`，`idleleo` SHA-256
`67130a6592444d7dd21785800655b5445dc0e369e6ab4fe43b0ff112e23498d2`，
`idleleo-recover` SHA-256
`60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。
在授权 Ubuntu 容器以固定 Go 1.27.4 镜像构建，使用 `-mod=vendor -trimpath -buildvcs=false`。
CLI 包测试、gofmt 与 Go 文案检查均通过。

主契约要求当前页帮助和语言切换，视觉规范允许调整非数字快捷键。既有候选在端口结果页拒绝两键。
本轮仅为公开端口结果接入快捷键，按真实结果列出可用后续操作；返回或换语言不重新执行事务。
明确进入恢复状态且旧端口未验证时，提示先检查服务和数据面。

真实 TLS/WS 菜单由 443 切至 8443。新端口 TLS 握手验证通过，Xray/Nginx 均 active。
页面仍明确区分配置提交和代理业务探测。实测 `?` 显示任务帮助并回到原结果，
`L` 从英文切为中文，正文和操作栏一起重绘。进详情、返回原结果和回到中文节点菜单均实跑。
导航前后两套配置树 SHA-256 一致。第一次脚本将返回锚点写成“修改对外端口”，
正式运行使用实际译文“修改对外入口端口”。失败提示首轮修改误伤既有预检失败输出，
收窄到明确回滚或恢复且未验证的状态后，原 CLI 测试通过。

[修改前](evidence/business/terminal-round4-independent-20261206/result-partial.png) ·
[修改后](evidence/business/terminal-port-result-20261206/result-partial-en.png) ·
[任务帮助](evidence/business/terminal-port-result-20261206/port-result-context-help-en.png) ·
[切换中文](evidence/business/terminal-port-result-20261206/port-result-language-zh.png) ·
[证据校验和](evidence/business/terminal-port-result-20261206/SHA256SUMS)

实施由 result_navigation 子 Agent 完成，result_evidence_audit 子 Agent 独立对照契约与旧候选转录，
主 Agent 集成、收窄失败提示、构建并执行独立 PTY 验证。此轮证据只覆盖端口未验证结果的新增导航。
其余结果页、端口成功和失败变体、窄屏与六语影响面须继续按契约复核。

## 同候选补跑 · Reality 成功、端口拒绝与六语窄屏

使用同一候选在授权 Ubuntu 的独立容器上重跑。Reality 直连通过菜单切换至 8443，产品探针实际完成客户端请求；帮助打开后回到同一成功状态，配置没有新增写入。回退至 443 后探针再次成功，配置哈希恢复到起点。选用产品禁止分配的保留端口 9443 验证拒绝分支，原配置保持不变，不能将该拒绝算作事务中途回滚。

拒绝页六语各取 40×24、80×24、120×40，总共 18 帧。可见画面的失败标题、返回和输入提示均通过核对。另采集 6 张窄屏帮助转录和两张成功链路转录。波斯语这次为 PTY 逻辑顺序核验，既有 mlterm 实拍单独保留。

**发现本地化缺陷**。拒绝页标题、返回和帮助已本地化，非英文结果仍显示英文的底层保留端口原因。本次按呈现和操作可用性通过、原因翻译待修分别记账。全量 Go 测试、vet 和 CLI race 通过。首次全量测试遗漏 legacy 和 release 测试夹具，补齐精确提交的夹具后复跑成功。

[成功页](evidence/business/terminal-port-impact-20261206/port-success-en-80x24.png) ·
[成功页帮助](evidence/business/terminal-port-impact-20261206/port-success-help-en-80x24.png) ·
[中文窄屏拒绝页](evidence/business/terminal-port-impact-20261206/port-rejected-zh-40x24.png) ·
[18 帧核对](evidence/business/terminal-port-impact-20261206/frame-check.txt) ·
[证据校验和](evidence/business/terminal-port-impact-20261206/SHA256SUMS)

## 保留端口拒绝原因 · 修复后复验

产品候选 `8fc765d4fc3a93fed088520bb4047b8a7dc4c24e`，`idleleo` SHA-256
`15c1a3c2dc6c6e2cd218b8af17c8065da7fc4aee01e41796f2d731e92b6400dd`，
恢复工具仍为 `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`。
构建输入中的六个改动文件与精确产品提交逐项复算一致。

子 Agent port_error_localization 将核心拒绝转换为可识别的类型化错误。菜单用已有词库按会话语言显示原因，原始 stderr 仍保留在主动打开的详情。两份二进制对同一真实容器执行保留端口 dry-run，stdout、stderr 和退出码逐字节一致。

新候选在六语和三种终端尺寸下共 18 张拒绝页可见帧均实测显示本语言原因、结果、返回和提示。保留端口拒绝前后配置哈希一致。Reality 直连改到 8443 的客户端探针及回退 443 后的握手和请求通过。TLS/WS 与 Nginx 再次实跑了未验证结果、帮助返回与切换中文。Go vet、全量测试及 CLI/xraycfg race 通过。

[修改前的中文拒绝页](evidence/business/terminal-port-impact-20261206/port-rejected-zh-40x24.png) ·
[修改后的中文拒绝页](evidence/business/terminal-port-localization-20261206/port-rejected-zh-40x24.png) ·
[六语检查](evidence/business/terminal-port-localization-20261206/frame-check.txt) ·
[证据索引](evidence/business/terminal-port-localization-20261206/SHA256SUMS)

此定向回归闭合保留端口原因的菜单本地化。在线翻译实跑、跨终端覆盖、最终视觉签收仍按第四阶段账本跟踪。

## 精确提交重建与独立审查

单独从 `git archive 8fc765d4f` 导出 build 输入，用同一固定镜像和编译参数重建。两份可执行文件与实跑候选逐字节相同。固定 Go 1.27.4 下离线翻译工具 24 个用例通过，含新增/修改后重跑稳定、缓存复用和失败不写入。首次在本机试跑缺少 Go，正式运行迁至 Ubuntu。在线生成仍需已授权的服务与触发。

独立只读 Agent current_port_visual_qa 对照参考图 04，确认中文窄屏拒绝理由、原端口、状态和输入区可读。指出旧端口提示重复、已明确拒绝原因时仍提示查日志，以及成功页与参考图的区块分隔差异。已从本候选成功和未验证的原始 PTY 补生成截图。当前 [18 屏证据导航](screen-evidence-index-20261206.json) 分别绑定各图的真实产品提交及 SHA-256，作为跨阶段证据入口。视觉资格仍待审查。

[c5e54a3fa 的 Test Install](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47612591835)
首次运行失败于 security-regression。其余七条记录通过。已用原提交重跑失败任务，并在本轮检测到测试本身在报告文件树差异时可能被 pipefail 提前中止。诊断增强不改变断言。本地隔离 Ubuntu 容器通过了 Bash 入口拒绝和零系统写入验证。
