# 第三阶段冻结与交接

## 一、冻结对象

| 项 | 值 |
| --- | --- |
| 分支 | `work/go-hardening-parity-20261119` |
| 产品提交 | `3acfc620692a8e38d0c4458a0e1fee1d27fd357f` |
| 产品树 | `4e6cfbb9cc55ebc6a2d3a2579e0ee0d3344d4be1` |
| 提交时间 | 2026-12-04 03:34:01 +0800 |
| 上一阶段交付 | `a1e0838bdf2521f9e5e628ad9411c2527afae61e` |
| 历史冻结源码 | `3e45358f4530143769224897a56184275bdef7e4` |
| `idleleo` SHA-256 | `5d2f27ce573d05e8acc8274cdda44ab6c9a6333b50d0d234cf96db992e091c9a`（18,064,426 字节） |
| `idleleo-recover` SHA-256 | `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`（8,535,910 字节） |
| Go 版本 | `go1.27.4 linux/amd64` |
| 构建镜像 | `golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5` |

机器可读版本：`candidate-round3-20261204.json`（含构建命令、VCS 戳说明、容器启动参数、i18n 与帧计数）。

## 二、产品提交序列（相对 `a1e0838bd`）

| 提交 | 内容 |
| --- | --- |
| `0aedde29d` | 七条缺陷 + i18n 六语回填（预览双端点、结果态统一、CLI 文案键化） |
| `b27c44389` | 标签分隔符改走 catalog（`menu.label.separator` / `menu.label.pair`） |
| `5b870cfc8` | 选项行对齐（只有页脚行标 `Bar`）+ 添加用户页层级（Title=父级、Breadcrumb=动作） |
| `f55f060e7` | 预览链接需要真实地址：`S` 后按需询问地址并用 `--host` 复算 share 链接 |
| `57acd0cdd` | 把 `linksHostHint` / `linksHostPrompt` 两键补进 `i18n/go/catalog_keys.json`（只动 manifest，不改二进制） |
| `41ef929c4` | 取消确认后只保留一套操作栏；端口详情页返回节点管理 |
| `47032bdc5` | 任务取消页等返回键再返回，避免与父页叠成两套操作栏 |
| `4dfb018e6` | 四条被 go-parity 英文断言的 stderr 文案还原英文 |
| `3acfc6206` | 再还原 `no Go release channel…` 与 `invalid --timeout`（最终候选） |

`57acd0cdd` 只改 manifest（离线校验用），不改二进制：从该提交的干净导出重建与 `f55f060e7` 哈希相同，已实测（`~/r3-freeze3`）。`41ef929c4`、`47032bdc5` 是独立 QA 之后的两轮修复（页面渲染与导航）；`4dfb018e6`、`3acfc6206` 是推送后 CI 变红引出的第三轮（stderr 文案还原，分两批：先四条，`4dfb018e6` 之后 F14 仍红，再补两条）。二进制随之变化：`b2fdff85…` → `6eaffcca…` → `ccf4154c…` → `0539f315…` → `5d2f27ce…`。

## 三、构建可复现性

两次独立构建，两次同哈希（都从 `git archive` 的干净导出开始）：

| 目录 | 来源 | 结果 |
| --- | --- | --- |
| `~/r3-freeze7/out` | `git archive 3acfc6206` 干净导出（无 `.git`） | `5d2f27ce…` / `60a5accf…` |
| `~/r3-freeze7b/out` | 同一提交第二次干净导出 | 同上 |

命令：`CGO_ENABLED=0 GOARCH=amd64 go build -mod=vendor -trimpath -buildvcs=false -o out/<bin> ./cmd/<bin>`。`-buildvcs=false` 是必要的：导出目录没有 `.git`，容器内 root 读宿主 uid 的 `.git` 会直接失败；VCS 信息改用 `candidate-round3-20261204.json` 显式记录。

## 四、证据归属

- 证据根：`evidence/business/terminal-round3-20261204/`，110 个文件、1,481,651 字节。
- 索引：`evidence-index-round3-20261204.json`（逐文件 SHA-256 + 脱敏复扫结论）。
- 所有 36 张屏幕、47 条转录、6 张改前/改后、7 份业务证据都来自同一个挂载：容器内 `/opt/candidate/idleleo`（只读）指向 `~/r3-freeze7/out/idleleo`，即上表的 `5d2f27ce…`；容器名 `idleleo-r3e`。
- 原始未脱敏转录只留在宿主机 `~/r3-evidence-e/frames` 与 `~/r3-raw-frames-e`，**不进仓库**；仓库里只有脱敏后的 `redacted/`。

## 五、被取代的候选

`57acd0cdd` / `b2fdff85…` 是独立 QA 之前的候选。QA 指出移除用户取消页双操作栏、链接帧看不到链接两条问题后，产品再改四轮（`41ef929c4`、`47032bdc5`、`4dfb018e6`、`3acfc6206`）并每轮整批重跑，最终候选为 `3acfc6206`。旧候选的哈希留在 `candidate-round3-20261204.json` 的 `superseded` 段，可追溯。

## 六、CI 与推送

- 推送方式：快进（fast-forward）到 `work/go-hardening-parity-20261119`；**不强推、不合并主线、不打标签、不发版**。
- 推送后需记录的 workflow：本轮改动触及 `internal/cli/**`、`internal/i18n/catalog.json`、`i18n/go/*`，会触发 Go 门禁与 i18n 工作流。最终 SHA 的工作流链接、事件与结论在推送完成后补录于本节下方。
- 前端推送前本地已通过：`check_go_user_messages.py`（0 findings）、`check_go_i18n_workflow.py`、`.223` 上 `go build`/`go vet`/`go test ./internal/cli/...`。

最终推送 SHA：`90fff16a3`（文档措辞修正；产品代码仍是 `3acfc6206`）。该 SHA 上 8 个 workflow 全部 success，逐个链接如下：

| workflow | 事件 | 结论 | 链接 |
| --- | --- | --- | --- |
| Privacy Guard | push | success | [47191546729](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191546729) |
| Privacy Guard | pull_request | success | [47191585973](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191585973) |
| Go CLI catalog | pull_request | success | [47191585939](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191585939) |
| Go preview qualification (NOT FOR RELEASE) | pull_request | success | [47191585825](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191585825) |
| Go real-root change acceptance (container) | pull_request | success | [47191585728](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191585728) |
| Go parity stage gate | pull_request | success | [47191585700](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191585700) |
| Go production parity release qualification | pull_request | success | [47191585731](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191585731) |
| Test Install | pull_request | success | [47191586067](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47191586067) |

补充说明（两个中途变红、已定位并修掉的门禁，均属本轮自有产物，不是放宽产品规则）：

- `Test Install` 的 `security-regression` 先在 `4dfb018e6` 之后的证据提交上红在 `no production output path carries a literal ANSI escape`，命中的是本轮渲染器 `build_frames.py`（必须写出 ESC 才能剥掉「下一页清屏」）。该门禁自带 `CAPTURE_HARNESS_FILES` 扩展点，按注释意图加入文件名后 `production-risk` 归 0；生产侧自检未动。
- 随后同一门禁又在 Markdown 检查上红一次：报告里为了说明「生产规则没放宽」，直接引用了 `install.sh` 那处颜色字面量，而 Markdown 也在扫描范围内。改写措辞（不写字面量）后通过。
- 两次都保留在提交历史里（`6c48e5aa3`、`90fff16a3`），可追溯。

一个提交无法包含它自己的运行 ID，所以上表记的是 `90fff16a3`；本文件所在的文档提交随后用同一套 8 个 workflow 复跑，结果同样全绿（在该 SHA 的 Actions 页可直接看到，这一条不靠自述）。

本地在推送前已通过：`check_go_user_messages.py`（0 findings）、`check_go_i18n_workflow.py`、`test_color_output.py`（79 passed / 0 failed）、证据树 `verify_index.py`（matches）、`index_round3.py` 复扫（0 hits）、`check_evidence_hygiene.py`（0 findings）。

## 七、交接给业主的三件事

1. **技术验收建议**：接受 `3acfc6206`。
2. **独立 QA**：见 `report-round3-20261204.md` 第六节（只读复核，非签收）。
3. **签署状态**：未签署。视觉最终裁定与下列两项留白交业主：
   - 契约屏文本与真实页面措辞的差异（`screens.json` 自标为设计参考，这些措辞自 `a1e0838bd` 起未变）；
   - 34 条 CLI 英文文案是否翻译（菜单不可达，逐条理由在允许清单）。
