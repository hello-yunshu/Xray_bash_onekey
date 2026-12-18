# Xray Go 多语言专项审计

- 日期：2026-11-28；远程 HEAD `cda24fb64a89a6947f61c54485beb957c0489043`；产品候选 `2ccbeb3ca56bed006d85c7fa4f582f96a145ccfd`。
- 用户新要求：多国语言是正式产品能力，必须做好；不接受将 OPS-30 缩减为仅中英文。其他三项产品取舍可按上一轮建议方向收敛，但正式差异登记仍需绑定证据和授权，不由开发工具扩大范围。
- 结论：OPS-30 保持 FAIL，P1 产品交付阻断。六种语言应全部提供可用产品输出。当前不建议整体重构 CLI 或重建翻译平台。

## 1. 源码证据

| ID | 定级 | 问题 | 证据 |
|---|---|---|---|
| L01 | P1 | zh/en 各19个消息键，fr/fa/ru/ko 全部英文回退；Complete 静态声明不等于产品完整 | internal/i18n/i18n.go |
| L02 | P1 | 文本状态、证书、统计、日志及通用错误有大量硬编码英文 | internal/cli/cli.go:392-419,438-486；stats.go、cert.go、xraylogs.go |
| L03 | P1 | TTY 菜单固定英文，只有 status/show/config inspect/help/exit，无语言切换入口；没有自适应布局 | cli.go:354-376 |
| L04 | P1 | 自动翻译 workflow 仅触发 main 的指定 Shell/翻译工具路径，xgettext --language=Shell；没有 Go 提取、词库生成或构建门禁 | .github/workflows/i18n.yml |
| L05 | P1 | Shell 清洗会删除换行和引号，现有格式符正则不支持 Go 格式语法；翻译接受逻辑拒绝普通 %s/%d | i18n/tools/translate.py:52-57,135-153；text_quality.py:16-19；实际探针 |
| L06 | P2 | 帮助为一个巨型消息；中英文已不一致（ops summary 仅中文列出），证书清理帮助仍含 managed ACME state，与当前外部 ACME 保留设计容易混淆 | internal/i18n/i18n.go；deploy/certclear.go |
| L07 | P2 | 持久化安全和 Bash 格式兼容已有实证，但不证明翻译、菜单布局、错误语义及 JSON 契约完整 | internal/cli/language.go；OPS-30 原始 JSON；交付报告 F23 106/0 |

六个语言为 zh/en/fr/fa/ru/ko；Bash 的五个目标 PO 每个有1266个 msgid（含空文件头），扫描未发现 fuzzy 标记；这不是独立翻译质量认证。Go 两个 map 各19键，整块 help 是一键，不能拿数量比当覆盖率。

## 2. 现有自动翻译机制可复用与不可直接复用

复用 Qwen/LibreTranslate/Google provider chain、缓存、术语表、人工覆盖、失败重试/熔断、质量验证、受控 PR 工作流。现有 translate.py 目标固定五种非中文 PO，路径和版本文件为 Shell 目录；源语言默认中文。Go 采用独立消息域，中文源文和稳定 key，按 key+源文哈希缓存；只复用相同语义且通过 Go 格式验证的现有翻译。

不能直接把 Go help 或 fmt 文本扔进当前清洗函数：clean_translation 删除换行/引号；needs_fallback_translation 对普通 %s/%d 返回真，Go `%[2]d`、`%.2f`、`%t`、`%v`、`%%` 等不被现有正则识别。Go fmt 与 gettext/C 位置参数语法不同。必须保护并校验参数索引、类型、次数、格式及命令/flag/路径等不可翻译 token；保留布局、换行和引号。实际局部探针见 `xray-i18n-audit-20261128/probe.py` / `probe.log`、`format.go` / `format.log`。

## 3. 推荐最小架构（建议，不是已实施）

- 保留 internal/i18n 单一入口，消息清单使用稳定 ID + 中文原文 + 参数/上下文；Go 词库通过现有翻译后端生成 UTF-8 JSON 或 Go map 并 go:embed/编译内置。建议使用 JSON + 标准库，无运行时网络、gettext 或新依赖。不要直接加载 Shell PO 作为 Go 运行时词库。
- AST/显式标注提取人类可读输出，优先菜单、帮助、错误、警告、确认、状态、安装迁移、证书、用户、备份恢复、更新、统计。业务层保持稳定错误类型/状态码，展示层翻译；Xray/Nginx/systemd 原始诊断保留，加本地化摘要。不翻译 JSON 字段/枚举、退出码、命令/flag、协议标识、配置值、分享链接、原始日志。
- 把 help 拆成命令定义/说明键，防止六语手工复制漂移。现有机器可读或脚本消费的 text token 不应盲目翻译，先确定契约，必要时提供人类展示模式；所有现有 --json 结构不变。
- 保留 Bash language.conf 兼容读写、zh 默认、--lang 优先且不持久化。TTY 菜单增加语言入口并立即刷新，语言选项用本族名称；不需要恢复庞大 Bash 菜单。支持窄终端/宽字符/RTL 的可读降级，避免 ANSI、表格宽度损坏。明确 fr/fa/ru/ko 不得静默退回英语。未知语言/缺键明确提示；发布构建不得缺键。
- Actions：先无密钥只读 PR 检查 Go 源清单、词库完整性和 format 合同，再在可信分支复用现有 provider/cache/glossary/overrides 生成增量翻译；只对本次改动生成，失败不写入部分词库，生成产物可离线构建。现有 workflow 固定 main 与 i18n/auto-translations 分支且可自动合并，开发分支验证必须使用单独目标/只读 artifact 或授权 PR，不能调用现有 main 自动合并步骤。合并权限和密钥隔离不降低。

## 4. 最终验收

1. 六语消息 key 集与 canonical 清单一致，缺失、空、过期、fuzzy、格式不匹配为0；不是按 map 数量判断。保留无需翻译的协议/标识 allowlist，避免把所有英文 token 视为缺译。
2. 用真实 CLI 六语验证 help、菜单、状态、错误、危险操作提示、用户、证书、日志、统计、备份恢复、更新及迁移；跨语言同一命令退出码、配置、JSON schema/稳定值相同。危险命令在一次性容器执行，语言选择不改变运行配置。
3. 六语真实 PTY，语言切换、重启 CLI 后持久化、--lang 临时覆盖、Bash 迁移兼容、无 TTY 行为，40/80/120 列以及韩文/中文/波斯文显示。保留 F23 106 项，不用原测试替代六语输出测试。
4. 翻译工具验证增量提取、缓存命中、格式符缺失/改类型/乱序、保留换行/引号、术语、故意坏词库、provider 失败不发布半成品、重复运行无 diff。CI 用假 provider 作确定性测试，可信环境真实翻译一次，记录结果不泄露密钥。
5. 最终构建离线可运行；六语实际消息人工抽检关键安全语义，特别是续期/删除/回滚/拒绝，不依赖仅检测文字脚本。
6. 固定历史 Bash `0fa7052e` 对照原六语选择及关键菜单，与当前 Go/包装入口区分。OPS-30 真正六语通过后方可关闭，其他功能仅影响分析回归，不扩大架构；严格账本、CI 与冻结 SHA 一致，无主线合并/tag/release/生产 VPS 操作。

## 5. 审计边界

本轮读取远程源码、PO 文件及现有 Actions 配置，运行提取的 Python 函数与独立 Go fmt 探针（Go 1.23.2）；未独立构建完整项目、未运行 Docker/Expect、未调用实际翻译 API、未核实密钥或触发 Actions、未修改远程。翻译覆盖率的全面 AST 清点、全六语真实终端表现和 provider 执行须由后续 Codex 任务验证。原审计其他未闭环证据（历史基线、E1–E8、特定故障注入等）仍按既定有限范围处理。
