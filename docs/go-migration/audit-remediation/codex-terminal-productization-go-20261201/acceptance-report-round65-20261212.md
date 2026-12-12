# 终端产品化阶段中文验收报告（截至 Round67）

日期：2026-12-12。授权开发分支：`work/go-hardening-parity-20261119`。

文件名保留 `round65` 是为了维持既有链接；内容已更新至 Round67。

## 一、总体结论

**NO_GO / OPEN。`RELEASE_AUTHORIZED=NO`。**

已经显著扩展真实 PTY、六语、窄屏、结果反馈、业务事务和 relay 证据，并修复独立审查发现的多项问题；但主契约要求的统一最终候选 18 屏签收、owner 视觉接受、原生 RTL/Windows/手机、全拓扑复验、在线翻译、旧会话即时断开、balance 两后端、D2-07/D2-13 和正式 OPS 仍未全部关闭。`af9b82d87` 的 Test Install 也未通过，不能宣称最新 CI 全绿。

因此，本报告是**有证据边界的阶段验收**，不是 Goal 完成声明。未合并 main、未打 tag、未正式发布、未操作生产 VPS。

## 二、已完成的实际改善与验证

1. **六语信息与任务矩阵**：Round59 采集 36 个首页/维护/语言帧和 30 个添加、多用户、删除流程帧；Round60 增加六语 × 80/40 的高级 UUID 暂存页与删除结果共 24 屏，每场均真实添加/删除测试用户。
2. **结果不再把事务成功冒充业务成功**：用户增删首行改为“已提交；验证未完成”，使用 warning tone；保留 COMMITTED、配置已提交、客户端未验证及删除专属会话/下一步说明。
3. **NO_COLOR 页面不再追加残留**：屏幕控制与颜色解耦。NO_COLOR + xterm 保留清屏/归位但无 SGR；`TERM=dumb` 仍零 ESC。Round62 用四类结果流完成前后对照。
4. **长标题适配 40 列**：页面标题/面包屑按显示宽度换行。add/remove/UUID × 六语共 18 个 40×24 页面通过逐行宽度、滚动和关键文案测试。
5. **备份恢复真实闭环**：Round64 完成创建、验证、新增标记用户、dry-run、实际恢复；恢复 2 个文件并保留 pre-restore 归档，标记用户消失、配置精确恢复、Xray active。仅覆盖该 none/ws 单节点成功路径。
6. **relay 真实安装、编辑和恢复**：Round66 在独立 systemd 容器完成安装 8/8 检查；菜单编辑到 `18444/19444` 后真实请求返回 `relay-backend-second`，恢复 `18443/19443` 后返回 `relay-backend-ok`。外部 curl 的 verdict 没有持久化到首页，首页仍显示 unverified。
7. **证据可读性和绑定修正**：Round67 按字符 cmap 选择 CJK/Arabic/DejaVu 字体，缺字直接失败，重渲染 Round59/60/61；中文成功页和波斯语本族名不再因 DejaVu 缺字显示方框。add-user 改绑真实名称输入/自动 UUID 首屏，home-relay 改绑真实安装后的 Round66 画面。产品代码未改变。
8. **旧会话结论更精确**：Round63 观察到长请求在 COMMITTED 后约 39 秒以 curl 18 结束；旧 UUID 新连接为 curl 52 / HTTP 000 / 0 bytes。仍未证明所有旧会话被立即强断。

## 三、真实截图与前后对照

以下均由真实 PTY 字节经 VT100/pyte 重建，**不是设计样例，也不是物理终端照片**。Round67 的字体回退只修正证据图片渲染，不证明 Windows、手机或原生波斯语终端的字体、bidi/shaping 和阅读顺序。

### 当前代表画面

- [中文首页 80×24](evidence/round59-20261212/screenshots/home-zh-80x24.png)
- [中文首页 40×24](evidence/round59-20261212/screenshots/home-zh-40x24.png)
- [多用户列表](evidence/round60-20261212/screenshots/users-list-zh-80x24.png)
- [添加用户名称输入/自动 UUID 首屏](evidence/round60-20261212/add-user-input/screenshots/add-user-input-zh-80x24.png)
- [高级 UUID 暂存页](evidence/round60-20261212/screenshots/advanced-staged-zh-80x24.png)
- [删除预览](evidence/round60-20261212/screenshots/remove-preview-zh-80x24.png)
- [删除结果：验证未完成](evidence/round61-20261212/screenshots/user-remove-result-zh-80x24-color.png)
- [Reality 成功迁移 80×40](evidence/round61-20261212/screenshots/port-ok-zh-80x40.png)
- [故障回滚结果 40×24](evidence/round62-20261212/screenshots/port-error-en-40x24-nocolor.png)
- [备份恢复结果](evidence/round64-20261212/screenshots/11-restore-result.png)
- [relay 编辑后的真实首页](evidence/round66-20261212/rendered/edit-second-00-home.png)
- [法文 UUID 标题换行 40×24](evidence/round65-20261212/screenshots/fa-uuid-result-40x24.png)（render harness，未执行 UUID 轮换）

### NO_COLOR 修复前后

- 修复前故障页顶部残留旧预览：[Round61 before](evidence/round62-20261212/before/r61-error-en-40x24-nocolor.pty.log)
- 修复后当前页从首行开始：[Round62 after](evidence/round62-20261212/screenshots/port-error-en-40x24-nocolor.png)
- 对应报告：[Round62](report-round62-20261212.md)

### COMMITTED 文案前后

- 旧：绿色“变更已提交 / Change committed”，易被理解为业务成功。
- 新：黄色“已提交；验证未完成 / Committed; verification incomplete”，保留下方具体验证事实。
- 六语译文与测试见 `internal/i18n/catalog.json` 和 `internal/cli/menu_test.go`。

更早的系统性改版前后对照仍以 [Round30 报告](report-round30-20261211.md)、[Round28 独立视觉复核](visual-qa-round28-final.md)和 [18 屏矩阵](design-screen-matrix-round63.json)为入口；不能只用局部图片证明全部 18 屏已达到最终设计。

## 四、18 屏覆盖与菜单能力

[Round63 矩阵（经 Round67 修正）](design-screen-matrix-round63.json)已核对 **18/18 契约 ID 与证据文件存在**，但来源跨 r54/r56b/r61/r62/r65，不是统一最终 SHA：

- 真实运行/业务：home-healthy/narrow/fault、users、add/remove、port-preview、三类结果、取消、维护、语言、英文和 ASCII。
- 受限场景：home-new 只是空根发现而不是全新安装；home-legacy 是只读 `shell_version` 夹具而不是真实迁移；home-relay 是真实安装后画面，但首页 verdict 未持久化。
- 真实业务：Reality 成功/失败回滚、none/ws partial、用户增删、一次备份恢复、单次 relay 安装/编辑/恢复、Nginx/TLS 单一拓扑。
- Round67 初始独立复核为 10 PASS / 1 PARTIAL / 1 FAIL / 6 项直接目视不足；随后关闭中文字体、波斯语缺字和 add-user 错绑三项。该结论不是 18 屏整体 PASS，也不是 owner 签收，详见 [visual-review-round67.json](visual-review-round67.json)。

[菜单覆盖清单](menu-coverage-round66.json)逐项区分 REAL_E2E、REAL_PTY、CORE_TEST、FIXTURE 和 HISTORICAL。常用菜单已覆盖用户增删/UUID/分享/二维码、端口与传输、服务与日志、诊断、备份验证恢复、证书、更新、调度、迁移与修复等入口；普通流程无需填写 validator/systemd 路径。但“入口存在”不等于每个任务已在最终候选完成真实端到端复验。

balance 当前只有 `internal/deploy` 12 个 `TestBalance*` 通过及普通 Reality 节点明确拒绝；没有 reality-balance primary/secondary 菜单 list/add/remove PTY、两后端轮询、未知 SNI/非 TLS 隔离和真实客户端完整 E2E。

## 五、测试、CI、完整性与子 Agent

- `r61` 全仓 test/vet/race 通过；`r65` 在标题换行修复后再次通过，日志见 `evidence/round65-20261212/gates/full-test-vet-race.log`。r65 产品提交为 `bbc385cc7`，候选 SHA-256 为 `212f2cf9…f2a0`。
- `b15852c27`：七条主 workflow + Privacy 共 8 个可见运行全部 success；`35221fde1`：8 项可见 CI 全部 success。这些只代表各自历史提交。
- `af9b82d87`：stage、real-root、release qualification、preview、catalog、Privacy 成功；**Test Install failure**。True Fresh Install 的诊断显示 Microsoft Ubuntu 软件源 InRelease 返回 403，apt 更新失败，随后托管 Shell、配置、Xray 二进制/服务不存在；结果为 6 passed / 7 failed，release-gate 失败。不能据此认定是菜单代码回归，也不能宣称后续安装阶段已通过。记录见 [Round67 CI 摘要](evidence/round67-20261212/ci-af9b82d87.json)。
- Round67 对 Round59、Round59 user-locales、Round60、Round61、Round66 及 8 个镜像证据目录执行逐清单 `shasum -a 256 -c`，**2,347 项全部 OK**；这只证明完整性，不证明视觉或业务合格。
- 颜色安全回归本地 **101 passed / 0 failed**；F23 六语 NO_COLOR 菜单/帮助断言通过。
- Round59 独立 QA 检查 66 屏并提出 COMMITTED 语义风险；Round61–63 独立代码审查确认 NO_COLOR/测试边界，同时发现法文长标题越界，已在 Round65 修复。Round67 独立复核确认三项证据问题关闭，但仅限该三项。
- 子 Agent 未批准差异、未降低门禁，也未替代 owner 签收。早期工作包记录继续以 `agent-handoffs-round35.md` 等历史账本为准。

## 六、仍未关闭的验收项

1. 统一最终 SHA 的 18 屏重拍、独立设计终审和 owner 最新接受；用户明确不满意仍是独立阻断。
2. 完整六语 × 40/80/120 × 不同高度 × 彩色/ASCII/NO_COLOR/RTL 笛卡尔矩阵；目前仅代表组合。
3. 原生波斯语 bidi/连写、Windows Terminal/ConPTY、真实手机 SSH。
4. 删除用户前持续增长 + 内核 FIN/RST 精确时序及 WS、Reality/TLS 多传输验证。
5. balance 完整 primary/secondary 两后端 E2E；relay 其他拓扑及首页探针 verdict 持久化。
6. DNS/域名、其他传输、迁移激活、正向组件更新及多拓扑备份/恢复/失败回滚。
7. Nginx/TLS 公共 CA/域名、证书轮换及双端口最终候选复验。
8. 剩余动态 doctor/service/stats/ops/UsageError 句子级本地化与在线 Actions 翻译、第二次无变化验证。
9. D2-07 计划任务更新接管、D2-13 可信正向更新与 Bash/Go 对照、正式 OPS 34 类重签。
10. 最新提交的 True Fresh Install/release-gate 失败需在不降低门禁的前提下重新取得有效结果。

## 七、账本索引

- 最新顶层状态：`report.md`、`tasks.md`、`evidence-index.json`
- 本轮详细报告：Round59、60、61、62、63、64、65、66；Round67 为证据与 CI 修正记录
- 18 屏：`design-screen-matrix-round63.json`；菜单覆盖：`menu-coverage-round66.json`
- 视觉复核：`visual-review-round67.json`；完整性：`evidence/round67-20261212/checksum-verification.json`
- 证据完整性：各轮 `SHA256SUMS`
- 产品提交：`a740f4000`、`b3f71a502`、`b15852c27`、`bbc385cc7`
- 最新已复核证据提交：`af9b82d87`
