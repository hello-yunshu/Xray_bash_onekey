# Round28 最终证据包：bdaaad207 / c06af69f

## 候选与范围

- 最终产品提交：`bdaaad207d17822d42c32c07abff28b96e91d047`。
- 最终 `idleleo`：`c06af69f360fc80e86d8cf1ef4ba13c42452df5a68ca9c8ec99d858448b90789`。
- `idleleo-recover`：`edc70a348643823155813a54e27850ac0b3b876f686e3e23e18ed0948770a7ba`。
- 工具链：Go 1.27.4 linux/amd64，`golang:1.27.4-bookworm`，vendor。
- 最终提交七项 GitHub Actions workflow 全部成功；本地分项 rc 与 CI 原始列表见 `gates/`、`ci-runs.json`。

## 真实业务矩阵：602ec568f / 05b09705

`matrix-602ec568f/` 保存最终布局修复前的完整真实节点矩阵：

- 354 项脚本检查通过、0 失败；326 份 PTY 捕获。
- 真实菜单安装 Reality、独立 SOCKS 客户端 HTTP 301/167、添加用户、取消零写入、故障首页、端口占用失败、443→8443 成功迁移及新端口客户端复验、卸载后新装页、旧版首页。
- 288 个六语 × 40/80/120 列 × 24/40 行任务场景。
- 该候选包含主用户确认前保护，但不包含最后的低高度删除确认布局压缩。
- 原始日志在 `pty-raw-logs.tar.gz`；pyte 还原文本在 `pty-render-text.tar.gz`。PNG 未全部入库，精选图在 `screenshots/`。

## 最终确认页补拍：c06af69f

`confirmations/` 是最终候选的 72 份确认页 PTY：

- 六语 × 六种尺寸 × 非主用户删除预览/主用户保护。
- 使用一次性双用户只读 fixture root，不运行删除事务、不验证 Xray 业务写入；因此只证明菜单呈现、输入路径和取消，不冒充真实删除成功。
- 法/俄/中 40×24 已经目视复核：标题、目标、入站、删除影响、默认 No 和操作项同屏。
- 原始日志与还原文本分别压缩保存；`capture.log` 的 72 次 CAPTURED、0 次 CAPTURE_FAIL。
- 早期路径错误和权限错误未作为通过证据；最终文件均来自 `confirm-final`，并完成全量脱敏与所有权修正。

## 合并语义结果

`matrix-validation.json`：**288/288 PASS，0 OPEN**。

- 216 个非确认场景来自 `602ec568f` 的完整矩阵。
- 72 个删除/主用户场景使用 `c06af69f` 最终补拍。
- 这是目标页到达、关键词、裸键和 fmt 异常的自动校验，不等于逐屏设计签收、波斯语原生 bidi 或全部业务任务成功。
- 中文长句按稳定保护 clause 匹配；波斯语比较忽略渲染器同样移除的 ZWNJ/ZWJ，不证明真实终端 shaping。

## 截图来源

- `home-*`、`result-*`、`language-*`、`home-ascii-*`：`602ec568f` 真实节点矩阵。
- `matrix-remove-*`、`matrix-primary-*`：`c06af69f` 最终 fixture-backed 确认页。
- `network-groups-r28`：更早的 `87d4ff0ed` / `84e43525` 任务页，仅作 Round28 IA 视觉对照，不是最终哈希直证。
- `users-selected-r28`：因 QA 发现旧 `84e43525` PNG 含未脱敏测试账号，已替换为 `602ec568f` 的脱敏用户页（`<user>`）。它不是 `84e43525` 原图，也不是最终 `c06af69f` 直证。

所有 PNG 均由真实 PTY 字节经 pyte 和系统默认字体还原，不是 HTML 设计稿或 Windows Terminal 桌面照片。压缩日志已扫描邮箱、UUID、分享 URI、私网 IP、`<evidence-home>` 和本机用户路径，0 命中；PNG 像素不能仅凭 grep 证明绝无敏感信息，因此只保留上述非凭据页面。

**隐私更正：** 独立 QA 发现本包最初的 `users-selected-r28-80x24.png` 取自未脱敏的旧候选，含测试邮箱。当前版本已替换为脱敏图，其余精选图对应 render 的邮箱扫描为 0。普通新增提交不会消除已推送历史中的旧 PNG；如需清理 Git 历史，必须另行获得明确授权。详见 `../../visual-qa-round28-final.md`。
