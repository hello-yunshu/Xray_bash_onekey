# 终端产品化阶段中文验收报告（截至 Round120）

日期：2026-12-15。授权开发分支：`work/go-hardening-parity-20261119`。

文件名保留 `round65` 是为了维持既有链接；顶部状态已更新至 Round120（产品提交 `00931593c`，r120c，1,407 catalog），下方 Round109 及更早内容作为历史验收记录保留。Round110–120 的逐轮证据见对应 `report-roundNN`、`menu-coverage-roundNN`、`evidence/roundNNN-*` 与屏幕矩阵；本文件不是统一最终签收。

## Round110–120 总体验收对照

**总体：`NO_GO / OPEN`，`RELEASE_AUTHORIZED=NO`，owner 视觉接受未授予。**

| GOAL 要求 | 当前可核实证据 | 仍未证明 |
|---|---|---|
| 18 屏统一设计语言与真实截图 | Round114 完成 18/18 真实 PTY、VT/PNG 和尺寸校验；独立初审 15 PASS / 3 PARTIAL / 0 FAIL，两项限定 CLOSED；Round115 又修 ASCII、节点名、用户结果与维护父项，10 张新真实画面 10/10 结构通过、4 项限定复核 CLOSED | 18 屏不是同一最终 SHA；最新共享布局后未统一重拍；结果 shell、页界、密度、中文折行和全部视觉仍需独立终审与 owner 接受 |
| 常用任务与对象/结果交互 | 未选 S/C/U/R 六语提示；端口 D/d、只读结果与状态页导航一致；端口/证书详情切语返回重建；日志停止页 `?/L` 已真实 PTY 验证；OPS 40/80 列真实 PTY 干净退出；端口六语分页模型 18/18 | 全部任务真实 PTY、所有结果循环统一 `?/L`/返回契约、证书/端口详情新路径实拍、真实签名组件更新、全部失败与恢复路径 |
| 六语与 Actions | catalog 1,407；doctor/恢复/组件预检及 OPS、备份锁、Bash 归属等稳定消息补齐；Round114 五类页面 180/180（含 5 个替代重拍） | 六语 × 全部 18 屏、全结果状态和剩余动态消息；在线 Actions 真实验证、原生 RTL 与字形/bidi |
| Go 核心、安全与事务 | 所有菜单仍调用既有 CLI/core；本轮未重写业务管理逻辑，未放宽 Guard/finalrule/回滚；多次采集前后配置 SHA 不变 | 全拓扑、迁移、恢复、旧会话、故障注入与事务中断矩阵仍未完整关闭 |
| 真实 Xray/Nginx/客户端 | Reality 分享 URI → 真实 Xray 客户端公共 HTTP 200/64 字节；Nginx TLS 8443 → WS 10000 分享 URI 在固定受管叶子证书下同样 200/64；QR zbar 载荷与 CLI URI 哈希一致；服务端访问日志相互印证 | 回环 origin 超时；公共受信证书/ACME/有效期、Nginx 端口变更回滚、多用户/多 inbound、手机扫码 App、全拓扑与完整数据面矩阵 |
| 构建、门禁与 CI | r118a/r119b/r120c 全量 test/vet/race/catalog/build 通过；`efeec0661` 8/8 CI；`3dcb6a35c`、`8701de07b`、`a5d684cb7`、`597d882e9`、`6fa975afe`、`ba9456b0e` 也有 8/8 记录 | `00931593c` 已 8/8 CI 成功；正式 OPS 34 类与重签未完成 |
| 交付物与子 Agent | `report.md`、`tasks.md`、`menu-coverage*.json`、`evidence-index.json`、`visual-review.md`、`agent-handoffs.md`、脱敏 raw/rendered、失败尝试和 SHA256SUMS 持续更新 | 最终 owner 验收、完整 D2/OPS 签字、发布授权；未合并 main、未打 tag、未发布、未操作生产 VPS |

代表真实图片：[ASCII 用户页](evidence/round115-20261214/rendered/ascii-users-after-chinese-40x24.pty.png)、[中文删除预览](evidence/round115-20261214/rendered/remove-preview-friendly-node-zh-80x24.pty.png)、[维护父项](evidence/round115-20261214/rendered/maintenance-short-update-zh-80x24.pty.png)、[未选对象提示](evidence/round117-20261215/users-unselected-r-zh-80x24.png)。这些均由真实 PTY 重建，不是设计样例或物理终端照片。QR 公开图已去除可解码模块。

---

## Round109 历史摘要

**Round109 增量**：修复已回滚 Reality 故障页“建议诊断但无直接诊断动作”、端口非法值退出任务和首步取消被覆盖、大用户名单挤出对象动作。完成六语故障 12 组 40/80 + 6 组 120×40、取消 12 组、zh/fr 诊断导航、30 用户隔离 root 目标绑定和受控更新 15/15。全量 Go 门禁、race、catalog、r109f 构建通过。旧 r107a 误绑定已排除；各帧按 r109a/c/d/e 分别记录。最终 SHA CI 以 Round109 快照为准，外部 apt 403 与重跑不掩饰。整体仍 **NO_GO / OPEN**；详见 [Round109 报告](report-round109-20261214.md)。

**Round107 增量**：完成 18/18 契约屏真实 PTY 采集和 PNG/VT，修正首页、窄屏页脚、relay、用户、删除预览、维护和错误结果层级。真实用户增删、Reality 新端口客户端成功/恢复、REJECT 回滚及 none/ws partial 通过。查明 Round105 实际执行旧 r81e，r104c 绑定作废并保留更正记录。独立视觉仍有 NOT_VIEWED，错误页 r107c 尚待复审，owner 未签收，其他 Goal 项未关闭；整体 **NO_GO / OPEN**。详见 [Round107 报告](report-round107-20261214.md)。

**r108a 六语补充**：六语首页 × 40/80/120 共 18 组通过画面/宽度/高度检查；六语添加名称、删除预览、端口预览 × 40/80 共 36/36 通过。法文 40 列端口预览初次 29 行，已用窄屏专用文案降至 17 行并重拍。成功/失败/取消结果的完整六语矩阵、40 行、原生 RTL 和 owner 视觉仍未完成。

**Round105 历史更正**：当时记录的 14 屏 r104c 绑定后被证实无效，PTY 实际执行旧 r81e；该段仅作历史保留，不能作为最新候选证据。

**Round104 增量**：证书清理完成分页计划、分类保留理由、紧凑确认和 apply 报告一致性校验，复用既有 core 与计划 SHA，不改变删除/事务规则。六语 core 测试、真实取消/删除和 40 列 30 项长计划 5 页 PTY 通过，第三方文件在真实删除中保留。所有保留原因实拍、真实 ACME/引用/回滚、六语 PTY 和 owner 视觉验收仍未关闭，整体 **NO_GO / OPEN**。详见 [Round104 报告](report-round104-20261214.md)。

**Round103 增量**：用户 S/C 与主菜单 `1 → 2` 分享统一为结构化结果页，QR 失败/尺寸/ASCII/超宽均保留完整链接，真实矩阵经 zbar 解码与原 URI 一致。未做手机扫码、客户端导入、六语真实分享或多对象矩阵。详见 [Round103 报告](report-round103-20261214.md)。

**Round100 增量**：六语 × 40/80/120 首页真实 PTY 18/18 干净退出，通过行宽、24 行高度、提示符和裸词条检查，r34 配置未变。仅覆盖首页健康/N/A 状态；其余设计屏最新 SHA 重拍、异常状态、40 行、NO_COLOR/ASCII、原生终端和 owner 验收仍未关闭，整体 **NO_GO / OPEN**。详见 [Round100 报告](report-round100-20261214.md)。

**Round99 增量**：首页协议/端口与用户/证书摘要在可容纳时合并为两行，r34 中文 80/40 列真实 PTY 均为三行状态摘要，配置未变；六语真实首页模型通过 40/80 宽度和 24 行高度检查。该局部改进更接近设计样例，但未完成最新 SHA 的 18 屏重拍、六语真实首页 PTY 或 owner 签收。`f38a113fe` 的 Rill 兼容性测试出现 5 秒超时，最终 CI 需单独核对；整体 **NO_GO / OPEN**。详见 [Round99 报告](report-round99-20261214.md)。

**Round98 增量**：流量采样与主机测速已完成结果页产品化，严格区分累计计数、最后区间速率、计数器重置与不可用状态；测速默认取消、失败不显示伪速度，并明确只代表主机下载。六语流量真实 PTY 全部干净退出，真实 Xray StatsService 沙箱、r34 未配置失败页和真实 Cloudflare 菜单测速均已取证；法语 40 列标点换行得到修复。未在受管节点启用 StatsService，未验证 Xray 客户端吞吐，测速六语真实 PTY、18 屏 owner 和其他 Goal 项仍未关闭；整体 **NO_GO / OPEN**。详见 [Round98 报告](report-round98-20261214.md)。

**Round97 增量**：Xray 卸载已有结构化结果和警告感知状态，core 不再静默忽略 Xray/purge 清理失败；六语共享 core 沙箱卸载与三组真实 core PTY 通过，配置保留得到核对。未对真实节点卸载，真实 systemd/Nginx 故障、purge、重装恢复和其他 Goal 项仍未关闭；独立审查最终全 CLOSED 未取得。整体 **NO_GO / OPEN**。详见 [Round97 报告](report-round97-20261214.md)。

**Round96 增量**：Fail2ban 安装/卸载结果已类型化，损坏报告不再显示成功，路径/raw 与第三方保留语义得到收敛；独立审查 5 个 MINOR 和 sshd TrustHint 相邻问题已修复。PTY 审计发现并修复了卸载任务未注册的问题，真实 r34 已从 `3 → F → 6` 到达确认页并取消。未执行真实安装/卸载，其他 Goal 项仍未关闭，整体 **NO_GO / OPEN**。详见 [Round96 报告](report-round96-20261214.md)。

**Round95 增量**：TCP 预览/应用/回滚已产品化，阻断条件、风险确认、结果与恢复状态分层；恢复日志后的权限错误和回滚重试误判两个 MAJOR 已修复并复核关闭。最终全量 Go 门禁、race、catalog 和 7/7 PR + push Privacy Guard 通过；真实英文菜单任务 PTY 与临时 Azure VM 完成 BBR/fq 应用及回滚，`.223` 宿主基线恢复。六语真实只读预览和明确标注的组件结果帧分别归档。完整首页连续写入、六语真实变更、真实故障注入、Xray 数据面收益及其他 Goal 项仍未关闭，整体 **NO_GO / OPEN**。详见 [Round95 报告](report-round95-20261213.md)。

**Round94 增量**：确认常用用户/服务流程不要求底层路径，删除未注册 `change-port` 的 validator/service 遗留输入；全量 Go 门禁通过，真实添加确认页无底层参数且配置未变。取消后干净退出未由本轮采集完成，不记为通过；整体仍 **NO_GO / OPEN**。详见 [Round94 报告](report-round94-20261213.md)。

**Round93 增量**：端口失败页按握手/服务/事务阶段及 reserved、busy、ownership、恢复状态提供下一步，修正 reserved 覆盖回滚状态和回滚文案矛盾。全仓 Go 门禁、137 源扫描、六语组件 PTY 与独立审查通过；未做新的真实网络故障注入，组件夹具不冒充真实数据面。整体仍 **NO_GO / OPEN**。详见 [Round93 报告](report-round93-20261213.md)。

**Round92 增量**：用户页未选对象时收起 S/C/U/R，选择后显示绑定对象与动作；修复审查发现的大写快捷键失效，并统一非交互渲染。真实单用户和一次性多用户副本的中英文/40 列 PTY 通过，真实配置未改。未做真实分享/UUID/删除 E2E，因此只是交互改善，不是 Goal 验收。整体仍 **NO_GO / OPEN**。详见 [Round92 报告](report-round92-20261213.md)。

**Round91 增量**：Guard 状态页完成真实路由、六语摘要/详情/重查和脱敏；独立审查推动 core 修复“读取失败误报 N/A”和“decoy 域名/元数据假同步”，多 `server_name`、陈旧或空元数据域名也已收紧。全仓 Go 门禁、137 源扫描、七组真实 PTY 和审查复核通过。真实节点只有 N/A，未变更 Guard；整体仍 **NO_GO / OPEN**。详见 [Round91 报告](report-round91-20261213.md)。

**Round90 增量**：Fail2ban 状态已接入 `3 → F → 4` 真实菜单，修复漏注册 mode 导致的通用输出；严格校验并完整汇总 jail 计数，部分查询失败/缺失或重复列表/异常计数 fail-closed；失败页不展开原始 IP、路径或 stderr。六语七组真实 PTY、14 张实际渲染图、全仓 Go 门禁和独立审查复核通过。真实节点均为已安装、0 jail，未做任何 Fail2ban 变更；因此它只关闭一个具体只读路由，不改变整体 **NO_GO / OPEN**。详见 [Round90 报告](report-round90-20261213.md)。

## 一、总体结论

**NO_GO / OPEN。`RELEASE_AUTHORIZED=NO`。**

已经显著扩展真实 PTY、六语、窄屏、结果反馈、业务事务和 relay 证据，并修复独立审查发现的多项问题。Round72 已在私有 Docker 双节点完成 reality-balance 正式安装、真实 Reality 客户端轮询、secondary 停机/恢复、SNI/明文隔离和菜单删除/重加，并修复 Nginx same-build include 与事务恢复缺陷。Round74 又完成六语编辑取消/零写入矩阵并隐藏 balance 不支持的传输字段。但主契约要求的完整全帧独立终审、统一最终 SHA 全量重拍、owner 视觉接受、首次 balance 部署向导、Windows 原生构建、原生 RTL/手机、全拓扑复验、在线翻译、旧会话即时断开、D2-07/D2-13 和正式 OPS 仍未全部关闭。最终产品提交 `7f7d39eef` 的 CI 以实时对账为准；`af9b82d87` 的 Test Install 失败历史继续保留。

Round85–89 又分别将迁移审计、防火墙、TCP、Rill 和 block 状态从原始输出/变更结果版式改为结构化只读页，复用现有 Go typed core，隐藏路径、SHA、自定义条目和原始诊断，并增加重查、详情与诊断入口。每轮全仓 Go test/vet、CLI race、catalog 与 zh/en 代表 PTY 通过；Round85 另有六语 bridge PTY。真实证据边界仍然明确：防火墙与 block 实拍主要是未配置状态，TCP 未执行应用/回滚，Rill 仅验证 absent，真实 iptables/阻断数据面与 active/stale 代理未验收。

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
9. **统一候选重拍与入口负例**：Round68 使用 r65 重拍 17 屏，home-relay 复用同 SHA Round66 画面；18/18 几何/关键文案检查通过，六语 36 个主屏/维护/语言帧宽度检查通过。闲置 EOF/SIGINT 有界退出，四种非 TTY 无命令调用均 rc2；真实 TLS/WS balance 只读列表通过。详见 [Round68 报告](report-round68-20261212.md)。
10. **独立视觉驱动的针对性修复**：Round68 独立复核 12 PASS / 5 PARTIAL / 1 FAIL；Round69 为 relay 增加无色 `[x]`、明确用户选择与 S/C/U/R 关系、去除添加页重复标签、压缩维护更新分组。五项 targeted 复核关闭，result-ok 补到真实 80×24；remove-preview 未独立目视。详见 [Round69 报告](report-round69-20261212.md)。
11. **Round70 证据整形与 balance 缺陷修复**：用 `textbbox` 补偿 RTL 越界裁剪，54 帧重渲染，language 图独立 CLOSED（仅限重建图）；真实 TLS/WS 添加额外 loopback 后端后发现无法删除，已缩小保护到受管 `127.0.0.1`，完成菜单增删和全仓 test/vet/race，原 fragment 哈希不变。`27d94e4cc` 8 项 CI 全绿。详见 [Round70 报告](report-round70-20261212.md)。
12. **Round71/72 reality-balance 数据面**：Round71 的普通 TCP 计数后端只证明 Nginx stream 轮询/SNI 隔离；Round72 进一步在两个独立 systemd 容器正式安装 primary/secondary，真实 Xray/VLESS/Reality 客户端完成 12/12 轮询、停 secondary 8/8、恢复后 rejoined、菜单重加后 8/8。未知 SNI 被拒、明文 HTTP 为 Nginx 400 且后端计数不增长。菜单删除/重加均有完整确认与结果帧。详见 [Round71](report-round71-20261212.md)、[Round72](report-round72-20261212.md)。
13. **Round72 Nginx 安装事务修复**：同版本 repair 现在先补缺失 include 占位；节点部署延迟到真实 fragments 写入并 Finalize 后激活；NoService 不调用 systemd；pre-repair main/unit 纳入持久 journal 和失败恢复。新增四条针对性回归，全仓 test/vet/六包 race 通过。
14. **Round74/75 编辑与结果文案**：六语配置编辑非法值重试/取消 12/12 且零写入，SNI no-change 真实通过；balance 编辑页隐藏不支持的传输和路径。Round75 将 no-probe、reload-skipped 两条固定结果警告接入六语 catalog；真实添加结果 PTY 未进入操作，未计为通过。
15. **Round76 证据门禁与错误文案**：`ad930f60c` 因两份 Round75 原始 PTY 文件名缺少 `.pty.log` 后缀而产生 150 项生产 ANSI 风险误分类；已原样改名、重算校验和，未改扫描器或阈值。`aa9ba72ca` 8/8 CI success。随后 12 类稳定 balance 错误接入六语展示，未知诊断保留；独立审查发现的数字主机参数类型与 `%q` 转义问题由 `97fa1913f` 修复，8/8 CI success。
16. **Round77 网络结果页层级**：结果页改为具体任务面包屑、独立失败结论与退出码、简明原因、按任务区分的下一步及单一返回/提示，去除“操作无法开始”的重复嵌套。六语测试、40 列宽度测试、全仓 test/vet/cli race 和 catalog 1,132 通过；真实中文 80×24、40×24 与英文 80×24 PTY 通过。r77c 另在 r55 真实添加/删除 ws 测试后端并精确恢复原 fragment 与 Xray 配置；真实操作发现的确认参数顺序和成功重试文案已修复。该改善不覆盖其他任务结果页、新后端数据面或 18 屏最终签收。
17. **Round78/79 primary 安装向导**：首次安装 `I→3` 支持 reality-balance primary，UUID/Reality 密钥/shortId 由 core 自动生成；参数/取消回归、全仓 Go 门禁、catalog 1,137 和预览 PTY 通过。Round79 在一次性容器完成一次真实菜单安装，双服务 active/enabled、metadata 匹配、drift 为空、18443/9443 监听和 upstream 正常。但真实客户端 HTTP 探测因回环 origin 超时失败，安装结果帧未采集，带初始 backend 安装和 secondary 自动加入仍未关闭。
18. **Round80 安装结果、分页与客户端复核**：真实结果帧已补齐，取消后停留，balance 面包屑和两条稳定警告六语化；安装/用户/网络/端口结果接入按实际高度计算的 `N/P`。六语全新 primary 安装矩阵、最终法语 40 列翻页、全仓 test/vet/race、1,148 catalog、131 源扫描和三个 SHA 各 8/8 CI 通过。最终单 primary 容器经公共 HTTP origin 取得 `REAL_CLIENT_PASS`，HTTP 200/589 字节。用户/网络/端口分页尚缺各自真实 PTY 代表证据；secondary、18 屏终审、全拓扑和 OPS 不因此关闭。

## 三、真实截图与前后对照

以下均由真实 PTY 字节经 VT100/pyte 重建，**不是设计样例，也不是物理终端照片**。Round67 的字体回退只修正证据图片渲染，不证明 Windows、手机或原生波斯语终端的字体、bidi/shaping 和阅读顺序。

### 当前代表画面

Round80 新增真实安装结果与窄屏分页：[中文 80×24 成功](evidence/round80-20261213/rendered/m-zh-80.png)、[英文 80×24 成功](evidence/round80-20261213/rendered/m-en-80.png)、[法语 40×24 第一页](evidence/round80-20261213/rendered/r80f-fr-01-page1.png)、[法语 40×24 第二页](evidence/round80-20261213/rendered/r80f-fr-02-page2.png)、[波斯语 40×24 结果](evidence/round80-20261213/rendered/m-fa-40.png)。这些是真实 PTY/VT 截图，不是设计样例；波斯语图仍不证明原生 RTL。

Round69 的 18 屏入口为 [screenshots 目录](evidence/round69-20261212/screenshots/)和[矩阵](design-screen-matrix-round69.json)。**18/18 原始 PTY 均来自同一 r69 候选**，但夹具和业务适用范围逐项标注。重点画面：

- [中文首页 80×24](evidence/round69-20261212/screenshots/home-healthy.png)
- [中文首页 40×24](evidence/round69-20261212/screenshots/home-narrow.png)
- [多用户列表与选择提示](evidence/round69-20261212/screenshots/users.png)
- [添加用户名称输入/自动 UUID 首屏](evidence/round69-20261212/screenshots/add-user.png)
- [删除预览](evidence/round69-20261212/screenshots/remove-preview.png)
- [Reality 成功迁移 80×24](evidence/round69-20261212/screenshots/result-ok.png)
- [故障回滚结果 40×24](evidence/round69-20261212/screenshots/result-error.png)
- [none/ws 部分成功](evidence/round69-20261212/screenshots/result-partial.png)
- [relay 不适用项文本标记](evidence/round69-20261212/screenshots/home-relay.png)
- [维护更新分组](evidence/round69-20261212/screenshots/maintenance.png)
- [六语语言页](evidence/round69-20261212/screenshots/language.png)

历史补充：[高级 UUID 暂存页](evidence/round60-20261212/screenshots/advanced-staged-zh-80x24.png)、[删除结果：验证未完成](evidence/round61-20261212/screenshots/user-remove-result-zh-80x24-color.png)、[备份恢复结果](evidence/round64-20261212/screenshots/11-restore-result.png)、[法文 UUID 标题换行 40×24](evidence/round65-20261212/screenshots/fa-uuid-result-40x24.png)（render harness，未执行 UUID 轮换）。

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

[Round69 矩阵](design-screen-matrix-round69.json)已核对 **18/18 契约 ID、证据文件与 r69 候选来源**；统一 SHA 重拍已完成，但不代表每屏都是真实安装/迁移或完整业务 E2E：

- 真实运行/业务：home-healthy/narrow/fault、users、add/remove、port-preview、三类结果、取消、维护、语言、英文和 ASCII。
- 受限场景：home-new 只是空根发现而不是全新安装；home-legacy 是只读 `shell_version` 夹具而不是真实迁移；Round69 home-relay 是只读 relay root 展示 `[x]`，Round66 真实安装/编辑证据另行保留，首页 verdict 未持久化。
- 真实业务：Reality 成功/失败回滚、none/ws partial、用户增删、一次备份恢复、单次 relay 安装/编辑/恢复、Nginx/TLS 单一拓扑。
- Round67 初始独立复核为 10 PASS / 1 PARTIAL / 1 FAIL / 6 项直接目视不足；随后关闭中文字体、波斯语缺字和 add-user 错绑三项。Round68 进一步逐张复核为 12 PASS / 5 PARTIAL / 1 FAIL；Round69 关闭其中五项 targeted 差距，remove-preview 未独立目视，波斯语 shaping/原生 RTL 未关闭。以上均不是 owner 签收，详见 [Round69 视觉记录](visual-review-round69.json)。

[菜单覆盖清单](menu-coverage-round69.json)逐项区分 REAL_E2E、REAL_PTY、CORE_TEST、FIXTURE 和 HISTORICAL。常用菜单已覆盖用户增删/UUID/分享/二维码、端口与传输、服务与日志、诊断、备份验证恢复、证书、更新、调度、迁移与修复等入口；普通流程无需填写 validator/systemd 路径。但“入口存在”不等于每个任务已在最终候选完成真实端到端复验。

balance 在 Round72 已补齐真实 primary/secondary 安装、菜单 list/remove/add PTY、两真实 Xray 后端轮询、故障转移/恢复、未知 SNI/明文隔离和客户端数据面；TLS/WS 额外 loopback 删除缺陷也已在 Round70 修复。Round78 已加入 primary 首次安装向导并自动生成本地身份，但实际全新 primary 菜单安装成功、secondary 安全加入/身份同步仍未关闭；公网双主机/DNS/CA 和其他传输拓扑也未覆盖，不能把 CLI 安装成功或向导预览扩大为完整菜单部署验收。

## 五、测试、CI、完整性与子 Agent

- `r61` 全仓 test/vet/race 通过；`r65` 在标题换行修复后再次通过。`r69` / `f8eb96449` 再次通过全仓 test、vet、host/runtime/change/cli race，日志见 `evidence/round69-20261212/gates/`；候选 SHA-256 为 `e1fe0b7e…f625`。Round74–76 再次完成全仓 test/vet、cli/deploy 等 race 与 catalog 校验；当前 catalog 为 **1,137** 条，最新产品提交为 `01d57b26f`；Round77 最终修复为 `3857edf02`，Round76 的 `97fa1913f` 已经独立审查修复。
- `b15852c27`、`ed8c81673`、`f8eb96449` 的 8 个可见运行均全部 success；这些只代表各自提交，不替代产品验收。
- `af9b82d87`：stage、real-root、release qualification、preview、catalog、Privacy 成功；**Test Install failure**。True Fresh Install 的诊断显示 Microsoft Ubuntu 软件源 InRelease 返回 403，apt 更新失败，随后托管 Shell、配置、Xray 二进制/服务不存在；结果为 6 passed / 7 failed，release-gate 失败。不能据此认定是菜单代码回归，也不能宣称后续安装阶段已通过。记录见 [Round67 CI 摘要](evidence/round67-20261212/ci-af9b82d87.json)。
- Round67 对 Round59、Round59 user-locales、Round60、Round61、Round66 及 8 个镜像证据目录执行逐清单 `shasum -a 256 -c`，**2,347 项全部 OK**；这只证明完整性，不证明视觉或业务合格。
- 颜色安全回归本地 **101 passed / 0 failed**；F23 六语 NO_COLOR 菜单/帮助断言通过。
- Round59 独立 QA 检查 66 屏并提出 COMMITTED 语义风险；Round61–63 独立代码审查确认 NO_COLOR/测试边界，同时发现法文长标题越界，已在 Round65 修复。Round67 关闭三项证据问题；Round68/69 完成 18 屏视觉复核和五项针对性关闭。子 Agent 未批准差异、未降低门禁，也未替代 owner 签收。
- 早期工作包记录继续以 `agent-handoffs-round35.md` 等历史账本为准。

## 六、仍未关闭的验收项

1. 统一 r69 18 屏的整体设计终审、remove-preview 独立目视和 owner 最新接受；用户明确不满意仍是独立阻断。
2. 完整六语 × 40/80/120 × 不同高度 × 彩色/ASCII/NO_COLOR/RTL 笛卡尔矩阵；目前仅代表组合。
3. 原生波斯语 bidi/连写、Windows Terminal/ConPTY、真实手机 SSH。
4. 删除用户前持续增长 + 内核 FIN/RST 精确时序及 WS、Reality/TLS 多传输验证。
5. balance 首次部署的普通用户菜单向导/身份引导、公网双主机复验；relay 其他拓扑及首页探针 verdict 持久化。
6. DNS/域名、其他传输、迁移激活、正向组件更新及多拓扑备份/恢复/失败回滚。
7. Nginx/TLS 公共 CA/域名、证书轮换及双端口最终候选复验。
8. 剩余动态 doctor/service/stats/ops/UsageError 句子级本地化与在线 Actions 翻译、第二次无变化验证。
9. D2-07 计划任务更新接管、D2-13 可信正向更新与 Bash/Go 对照、正式 OPS 34 类重签。
10. 最新 `f8eb96449` 的 Test Install/release qualification 已成功；仍保留 `af9b82d87` 外部软件源失败记录，不将历史失败改写为从未发生。

## 七、账本索引

- 最新顶层状态：`report.md`、`tasks.md`、`evidence-index.json`
- 本轮详细报告：Round59–66、[Round68](report-round68-20261212.md)、[Round69](report-round69-20261212.md)、[Round74](report-round74-20261212.md)、[Round75](report-round75-20261213.md)、[Round76](report-round76-20261213.md)、[Round77](report-round77-20261213.md)、[Round78](report-round78-20261213.md)、[Round79](report-round79-20261213.md)；Round67 为证据与 CI 修正记录
- 18 屏：`design-screen-matrix-round69.json`；最新菜单覆盖：`menu-coverage-round79.json`
- 视觉复核：`visual-review-round67.json`、`visual-review-round69.json`；完整性：各轮 `SHA256SUMS`
- 证据完整性：`evidence/round75-20261213/SHA256SUMS`（Round76 已重算并验证 8/8）
- 最新产品提交：`01d57b26f`；候选 r65 的 `bbc385cc7`、r69、r76/r76b、r77/r77b/r77c、r78/r78b 分别标注，不混用 SHA
- Round76 新增真实六语 balance 错误页：[中文](evidence/round76-20261213/pty/rendered/zh-reality-primary-error.png)、[英文](evidence/round76-20261213/pty/rendered/en-reality-primary-error.png)、[法文](evidence/round76-20261213/pty/rendered/fr-reality-primary-error.png)、[波斯文重建图](evidence/round76-20261213/pty/rendered/fa-reality-primary-error.png)、[俄文](evidence/round76-20261213/pty/rendered/ru-reality-primary-error.png)、[韩文](evidence/round76-20261213/pty/rendered/ko-reality-primary-error.png)；它们只覆盖本次错误路径，不是 18 屏终审。
- Round77 结果页前后结构：[中文 80×24](evidence/round77-20261213/pty/rendered/zh-remove-last-80x24.png)、[中文 40×24](evidence/round77-20261213/pty/rendered/zh-add-reserved-40x24.png)、[英文 80×24](evidence/round77-20261213/pty/rendered/en-remove-last-80x24.png)。
- Round69 证据基线：`ed8c81673`；Round68/69 账本提交：`41f3158e7`
