# Round70：波斯语证据整形修复、TLS/WS balance 增删与 loopback 缺陷修复

日期：2026-12-12。产品修复提交 `2bd840bb0`，i18n allowlist 修复 `8537cc8a6`。r70 二进制 SHA-256 `bb8552190191b599693d607081273883ee2c457238638998ee414c1ff70b93f0`。

**波斯语证据图项 CLOSED（仅限重建图）；TLS/WS 额外后端真实添加/删除通过；reality-balance primary/secondary 两后端 E2E、原生 RTL 与整体 owner 验收仍 OPEN。Goal 继续 NO_GO / OPEN。**

## 一、波斯语证据图：从断裂到完整可辨

Round69 最终视觉复核中，language 因波斯语断裂难读被判 FAIL。本轮先验证：

- `NotoSansArabic-Regular.ttf` 含所需阿拉伯字符及 init/medi/fina/rlig GSUB；
- Pillow Raqm/HarfBuzz 直接以 15px 绘制 `فارسی` 正常；
- pyte 行内字符为连续的 U+0641、U+0627、U+0631、U+0633、U+06CC，不是翻译字节损坏。

根因是实验性整段 RTL 绘制的文本越过 tile 左边界，被裁成残余笔画。修正为用 `textbbox` 计算实际边界并补偿绘制原点后，`فارسی` 完整连写、可辨认。

已用修正渲染器重生成 18 张 r69 契约画面和 36 张六语主屏/维护/语言帧，共 54 张；54/54 显示宽度检查通过。独立 Agent 对 `language.png` 给出 **CLOSED（仅限该渲染图）**，并确认 maintenance 无明显回归。

**边界：**这是真实 PTY 字节经 VT100/pyte 与支持 RTL shaping 的证据渲染器重建，不是 Windows、手机或原生 SSH 终端截图，也不证明终端的光标位置、阅读顺序、bidi 控制或用户实际输入体验。

## 二、TLS/WS balance：真实 add/remove 与产品缺陷修复

在 `idleleo-r55-nginx` 的真实 TLS/WS + Nginx 环境：

1. 原始唯一后端为 `127.0.0.1:10000 weight=50`，fragment SHA-256 `055d51a0…2c14`。
2. r65 首次 add 因缺少 `--container` 被写入门禁拒绝，文件未变化；加 `--container` 后真实添加 `127.0.0.2:10001 weight=10` 成功，Nginx/Xray active，并明确警告未做 liveness probe。
3. 同一 r65 remove 随后拒绝：`refusing to remove the local 127.0.0.2 backend`，因为实现保护所有 loopback；这造成“可添加但无法删除”的实际缺陷。
4. 对照 Bash 与 Go 模板，受管自有 Xray 后端固定为 `127.0.0.1`。修复后只保护 `127.0.0.1`，其他 loopback 仍受 host/port 匹配、最后后端保护、nginx 测试、锁和失败恢复约束。
5. `internal/deploy` 的 TestBalance 全部通过；新增/更新回归覆盖 `127.0.0.2` 可删除、`127.0.0.1` 仍拒绝、原最后后端保护不放宽。
6. r70 真实 remove 成功，列表只剩 `127.0.0.1:10000`，原 fragment 哈希不变，Nginx/Xray active。
7. 通过菜单 `3→B→2` 完成 WS host/port/weight/确认添加，再经 `3→B→3` 选择新后端并确认删除；9 个阶段的 PTY 已归档。

这关闭的是 **TLS/WS 额外后端管理与 loopback 删除缺陷**。没有启动第二个真实后端或验证轮询，也没有安装 reality-balance primary/secondary，因此不能据此关闭 reality-balance 两后端数据面、未知 SNI/非 TLS 隔离或真实客户端验收。

## 三、测试、CI 与事故记录

- r70 全仓 `go test ./... -count=1` 通过。
- `go vet ./...` 通过。
- `go test -race ./internal/host ./internal/runtime ./internal/change ./internal/cli ./internal/deploy` 通过。
- catalog **1,111** 条离线校验通过。
- `2bd840bb0` 的 Go CLI catalog 首次失败：新错误字面量未分类且旧 allowlist 精确匹配过期。`8537cc8a6` 更新后该 workflow success。
- `8537cc8a6` 的 production parity release qualification 中 F09 为 64 passed / 1 failed：唯一失败是 Python 断言仍查找旧错误子串 `refusing to remove the local 127.0.0.1 backend`；实际命令已按守卫要求 rc=1 拒绝删除。`27d94e4cc` 只更新精确文案匹配，仍要求 rc=1 和受保护地址，未跳过或放宽安全断言。最终 `27d94e4cc` 的 8 个可见 CI 全部 success，F09 与 production parity release qualification 通过。
- 本地完整工作树的消息扫描受到既有 `* 2.go/* 3.go` 未跟踪重复副本影响；精简树又没有 `.git`，扫描器按设计拒绝推断源集合。因此没有把本地 105 项噪音说成产品回归，最终以干净 CI 源的 catalog 结果为准。

## 四、仍未关闭

1. 8 张此前 NOT_VIEWED 的图片仍未由独立 Agent 目视；不能用文本检查替代。
2. 原生波斯语 bidi/阅读顺序、Windows/ConPTY、真实手机 SSH 未实测。
3. reality-balance primary/secondary 安装、reality list/add/remove PTY、两后端轮询、SNI/非 TLS 隔离与真实客户端。
4. 全拓扑、迁移、正向更新、多拓扑备份失败回滚、公共 CA/证书轮换、在线 Actions 翻译、剩余动态消息。
5. 每一输入/确认/事务阶段取消与信号、旧会话即时断开、D2-07/D2-13、正式 OPS 和 owner 最终视觉接受。

## 五、证据入口

- [Round70 渲染目录](evidence/round70-20261212/rendered/)
- [语言页修正图](evidence/round70-20261212/rendered/language.png)
- [54 帧布局检查](evidence/round70-20261212/gates/layout-check.json)
- [balance 菜单转录与结果](evidence/round70-20261212/balance-menu/)
- [全仓测试](evidence/round70-20261212/gates/go-test-all.log)
- [vet/race](evidence/round70-20261212/gates/vet-race.log)
- 代码提交：`2bd840bb0`；i18n 修复：`8537cc8a6`。

未合并 main、未打 tag、未发布、未操作生产 VPS。
