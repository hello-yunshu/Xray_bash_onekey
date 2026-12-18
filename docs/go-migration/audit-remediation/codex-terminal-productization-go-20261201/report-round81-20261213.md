# Round81：用户直达、删除预览、结果页提示与六语首页矩阵

日期：2026-12-13。

产品提交：`9d04350cd`（删除预览层级、对象与默认动作）、`8b6a2748b`（首页 `2` 直达用户对象工作区）、`fb91fbee1`（取消返回与重复 prompt）、`d801c2e3c`（同步格式输出 allowlist）、`b87072b37`（声明式 prompt 保留光标）、`58dac19b1`（测试尾随空格断言）。最终候选 `idleleo-r81e` SHA-256：`64d84fea4e1ef6558d0d582589658297e2784543fe759f3f6049c5eff98ee255`。catalog **1,150** 条。r81d `a0818654…e98104` 的 18 屏仅为中间证据，因为其结果页缺少输入光标。

**结论：本轮修复了三处可实际观察的交互问题，并取得六语首页 36/36 真实 PTY 布局检查、六语删除预览 12/12 取消零写入，以及真实端口成功/失败回滚/业务未验证三类结果证据。它们不构成 18 屏最终 owner 签收，也不关闭 secondary 安全加入、全拓扑、原生 RTL/Windows/手机、旧会话、在线翻译、D2-07/D2-13 或 OPS。整体 Goal 仍 NO_GO / OPEN。**

## 1. 实际产品变化

### 用户入口少一层

- 已安装节点首页选择 `2`：只有一个 VLESS inbound 时直接进入真实用户对象列表；多个 inbound 时先选择节点。
- 对象页继续使用 `A` 添加、数字选择用户、`S` 分享、`C` 二维码、`U` UUID、`R` 删除，`0` 返回。
- 没有新增第二套用户或事务逻辑；仍调用原有 `menuUsersPage`、`menuUserChange` 和受管 `xray user` core。
- 顶层旧 `2 → 1/2/3` 不再是主路径。CLI 的 `xray user list/add/remove/uuid`、参数、JSON、事务与回滚不变。

### 删除预览符合对象确认结构

- 标题改为“用户管理 / 删除用户…”，不再只有泛化的“删除用户…”。
- 对象字段由“目标”改为“用户”，保留真实邮箱、inbound、端口和具体风险。
- 肯定键改为“确认移除”，`0` 直接标为“取消（默认）”；删除页不再重复同一句默认取消说明。
- 只有输入 `1` 才执行；其他输入不确认。新增两个六语词条：`menu.userChange.user`、`menu.userChange.confirmRemove`。

### 结果页和取消返回

- 端口结果构造器已把唯一 prompt 纳入完整页面，交互循环不再追加第二个“选择操作”。无效输入后的局部重试仍只补一个 prompt。
- 声明式页面由统一渲染器补齐缺失的输入光标；已有 `>`/`›` 的完整 prompt 不重复追加，并去掉无意义的尾随空格。
- 通用只读分页结果同样删除重复 prompt。
- 用户确认页取消后只绘制取消结论，由现有暂停逻辑负责一次 `0` 返回，不再嵌套两层读取、要求多按一次 `0`。
- 旧暂停页脚补齐与其他页面一致的两列缩进；`i18n/go/user_messages.json` 中同一格式输出的精确 allowlist 字面量同步更新，未新增豁免类别。

没有修改业务命令、配置生成、事务、回滚、安全 finalrule、CLI/JSON schema 或机器枚举。

## 2. 改造前后对照

历史图来自 r69（产品提交 `f8eb96449`）或 r81d 中间帧，只作同路径对照；最终图来自 r81e。均为真实 PTY/VT 重建，不是设计稿。

| 项目 | 改造前 | 改造后 | 真实图对照 |
|---|---|---|---|
| 用户入口 | 首页 `2` 先进入“列出/添加/删除”分类，再选择 `1` 才到对象列表 | 单入站 `2` 直接到对象工作区；多入站先选节点；`A/S/C/U/R` 保持同一事务入口 | [before](evidence/round69-20261212/rendered/users.png) → [after](evidence/round81-20261213/screens-final-r81e/users.png) |
| 删除预览 | 标题只有“删除用户…”，字段为“目标”，按钮为“继续/取消”，默认说明另占一行 | “用户管理 / 删除用户”、用户对象、入站与具体风险；“确认移除”和“取消（默认）” | [before](evidence/round69-20261212/rendered/remove-preview.png) → [after](evidence/round81-20261213/screens-final-r81e/remove-preview.png) |
| 结果提示符 | 分页改造后曾重复两个“选择操作”；去重后又短暂缺少 `›` | 每页恰好一个 `选择操作 ›`，无效输入才局部补提示；ASCII 使用 `>` | [r81d 中间帧](evidence/round81-20261213/screens-final/rendered/result-ok.png) → [r81e 最终帧](evidence/round81-20261213/screens-final-r81e/result-ok.png) |
| 取消返回 | 取消结果的只读等待和旧输出暂停串行，需多按一次 `0` | 取消页后一次 `0` 回用户列表，再一次回首页；旧暂停页脚统一两列缩进 | [取消结果](evidence/round81-20261213/screens-final-r81e/result-cancel.png)、[一次返回后的用户页](evidence/round81-20261213/pty/direct-users/users-after-one-return.pty.log) |
| 首页与维护 | 七类编号、真实状态和维护分组已存在 | 本轮没有为制造差异而重排；首页继续保留真实证书建议。维护首项长标签留作后续优化 | [r81e 首页](evidence/round81-20261213/screens-final-r81e/home-healthy.png)、[维护页](evidence/round81-20261213/screens-final-r81e/maintenance.png) |

这些对照证明本轮发生了导航、对象语义和结果循环的实际变化，不宣称所有页面已达到最终设计目标。

## 3. 真实验证

### 构建、测试与 CI

在 `.223` 的 Go 1.27.4 容器实际执行：

- `gofmt -l cmd internal` 无输出；
- `go test ./... -count=1` 通过；
- `go vet ./...` 通过；
- `CGO_ENABLED=1 go test -race ./internal/cli -count=1` 通过；
- `translate_go.py --check`：**1,150 messages**；
- `d801c2e3c` 干净 detached worktree 的 `check_go_user_messages.py`：**131 product Go sources** 通过；
- `58dac19b1` 的 **8 个 workflow 名称均有同 SHA 成功结论**，最终快照 `ci-final-58dac19b1.json`。Test Install 与 production qualification 曾被后续证据推送的并发 CI 取消，已在同一 SHA 重跑成功；旧 Privacy Guard 取消运行由同 SHA 新成功运行取代，取消历史保留。`d801c2e3c` 曾在光标修复前取得 8/8 success，但不替代最终产品 SHA。

`fb91fbee1` 的 catalog workflow 曾因旧 allowlist 字面量失败，Test Install 因后续推送取消；没有把这些运行记为通过。失败原因和 `d801c2e3c` 修复记录保存在 `gates/ci-fb91-failure-excerpt.txt`。

### 六语首页矩阵

子 Agent 在真实 TLS+WS/Nginx 容器 `idleleo-r55-nginx` 上采集六种语言 × 40/80/120 列 × 24/40 行，共 **36/36 PASS**。每帧保留脱敏 PTY、pyte VT 文本和 PNG，并逐帧记录七类编号、语言、未解析 catalog key、越界输出、prompt 可见性与证书建议。

该节点真实证书状态为 0 天，因此首页带有证书续期建议；这不是无警告的 `home-healthy`。波斯语只证明 VT 单元格重建和布局检查，不证明原生 bidi/RTL shaping。

证据：`pty/home-locales/`，汇总 `pty/home-locales/summary.json`。

### 用户删除预览、取消与真实增删

在真实 Reality 容器 `idleleo-r34-visual` 上：

- 六语 × 80/40 共 **12/12** 删除确认与取消用例通过；每次取消前后配置 SHA 不变。
- 预览包含用户上下文、对象、inbound、确认移除和默认取消。
- 真实添加临时用户并取得 COMMITTED，随后通过同一受管用户流程删除；最终只剩原主用户，配置精确恢复 `49cb9b46abd07d630ab1b527ea9928d4e2ab92e51b28bfc1bf2c9fc956e6d64d`，Xray active。
- 12 个独立取消 PTY 的采集器清理超时被记为 `rc=-9`，没有伪称这些进程干净退出；添加、首次删除和同 PTY 闭环均有 `rc=0` 记录。harness 失败单独保留。
- 该批使用的是 `r81a` 与旧 `2 → 3` 路由；最终 `2` 直达路径另由 `r81d` 真实 PTY 验证：`2` 到对象页、`A` 到添加页、取消后一次 `0` 回用户列表、再一次 `0` 回首页。

证据：`pty/user-preview/` 及其 `summary.json`。最终直达/返回补充帧在 `pty/direct-users/`。

### 真实端口三类结果

在独立一次性容器执行，未操作生产 VPS：

- **result-ok**：`idleleo-r81-port` 上 Reality `8443 → 18445`，真实配置校验、Xray active 和新端口客户端请求通过；随后 `18445 → 8443` 恢复，配置 SHA 精确回到 `49cb9b46…6d64d`，metadata 匹配、drift 为空。
- **result-error**：同一容器注入针对 `127.0.0.1:18445` 的临时 iptables REJECT，客户端探测失败，核心回滚并明确“原配置和服务已验证恢复”；40×24 NO_COLOR 采集。故障规则已删除，8443 恢复监听。
- **result-partial**：独立 `idleleo-r81-partial` 通过正式 `xray install --mode none --transport ws --listen 127.0.0.1 --port 10086 --binary /usr/local/bin/xray --container` 安装，再执行 `10086 → 18086`。配置提交、Xray active，但 none/ws 没有 Reality 探测裁决，页面明确“客户端连接未验证 / 未返回探测结论”，没有冒充数据面成功。
- 修复后的 `r81e` 成功结果最终清屏帧经 VT 重建只有一个 `选择操作 ›`；重复“选择操作”和缺失光标均已消除。

证据：`pty/port-results/`、`gates/port-*.json`。

## 4. 18 屏与视觉审查边界

最终 r81e 已取得 **18/18 真实 PTY、脱敏日志、VT 文本和 PNG**，并由主线逐屏核对唯一输入提示符与光标字形，结果 **18/18 通过**。每屏来源、尺寸、真实事务或 fixture 性质见 `design-screen-matrix-round81.json` 和 `screens-final-r81e/summary.json`。`home-new` 使用空 root，`home-legacy` 使用只读 Bash 版本夹具，`home-relay` 使用临时角色元数据和未被 Nginx 引用的 fragment，并在采集后逐字节恢复原 metadata；这些不能冒充新安装、真实迁移或 relay 客户端转发验证。

独立浏览器 Agent 实际查看了最终 18 张 PNG：**17 张 PASS**；`add-user` 被报 FAIL，原因是静态图没有可见的硬件插入光标。原始 PTY 字节与 VT 文本均确认存在 `输入用户名称 ›`，因此该 FAIL 被准确归类为“静态证据未绘制硬件光标”，不是缺少提示符或无法输入。记录保留在 `visual-review-round81.json`，没有把它改写成 18/18 视觉 PASS，也没有伪造光标方块。**owner 接受仍 NOT_GRANTED，18 屏最终设计签收继续 OPEN。**

可直接打开 [Round81 审查索引](evidence/round81-20261213/review-index.html) 查看最终图、VT 文本和原始 PTY。`SHA256SUMS` 覆盖 354 个选定证据文件。

## 5. 仍未关闭

1. 18 屏最终独立视觉结论与用户/owner 接受；维护首页仍有较长的“状态/检查/应用”组合标签，可继续缩短。
2. secondary 安全身份同步/自动加入。Round72 的双后端数据面依赖预先提供兼容身份，不是普通用户安全加入流程。
3. 旧会话强断时序、全拓扑、DNS/域名、公共 CA、证书轮换、迁移/更新、多拓扑备份恢复与失败回滚。
4. 原生 RTL、Windows 原生 amd64、真实手机 SSH；本轮波斯语证据仍是 VT/字体重建。
5. 其他维护、日志、高级报告的 typed result、六语化和分页；不能宣称所有页面已统一。
6. 在线 Actions 增量翻译、第二次无变化验证、D2-07、D2-13 与正式 OPS 34 类重签。

未合并 main、未打 tag、未正式发布、未操作生产 VPS。
