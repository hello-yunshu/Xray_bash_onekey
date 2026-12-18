# 验收台账 · 第二轮（接管与开发）· 2026-12-03

冻结候选 `3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7`，源码提交 `3e45358f4530143769224897a56184275bdef7e4`（干净检出，`vcs.modified=false`）。
状态只有三种：`PASS`（本候选真实证据支持）、`OPEN`（未做或做了一半）、`BLOCKED`（外部条件缺失）。

| # | 任务 | 状态 | 证据 / 缺口 |
|---|---|---|---|
| 1 | 旧版接管：识别、只读检查、双入口提示 | **PASS** | `phase-a/logs/inside.log`；`home-legacy-80x24.png` |
| 2 | 迁移阶梯在菜单里执行（prepare → validate → activate） | **PASS** | `phase-a/summary.json` 15/0：`PREPARED → VALIDATED → COMMITTED`，入口切换、调度接管、配置字节未变 |
| 3 | 迁移回退（deactivate + 导出） | **PASS** | 同上：入口还原、旧脚本 sha256 `b754d9d9…` 字节一致、服务与数据面恢复 |
| 4 | 传输/域名编辑走菜单且不丢用户 | **PASS** | `phase-bcd/summary.json` 27/0：改 SNI 后新名可连、旧名被拒，原用户仍通 |
| 5 | 端口编辑（成功 + 失败回滚） | **PASS** | 443→8443 客户端出网、旧端口关闭；占用端口变更被回滚、配置不变 |
| 6 | 组件更新与 GeoData 更新分列入口 | **PASS** | `6 → 2` 下四个独立入口：Xray / Nginx / GeoData 更新 / 调度状态 |
| 7 | 真实证书续期（非 dry-run）+ dry-run 区分 | **PASS** | `phase-g/summary.json` 33/0：指纹 `1740B4C8…`→`5134C678…`、serial 变化、issuer 变 Pebble、90 天、TLS 握手验证、服务重启、客户端出网；dry-run 与"未到期"都不改文件 |
| 8 | 续期失败可见且不破坏旧证书 | **PASS** | 指向不可达目录：报失败、旧证书保留、服务 active、写 `alerts/cert-renew.json` |
| 9 | 加用户简化页（输入 → 确认 → 真实新用户可连） | **PASS** | `phase-bcd` 27/0：`e2e-bob` 真实出网，原用户不受影响；`add-user-80x24.png` / `add-user-confirm-80x24.png` |
| 10 | 加用户取消 / EOF / Ctrl-C 零写入 | **PASS** | 三次分别断言运行配置 sha256 与操作前逐字节一致 |
| 11 | 每个结局都有结果页（成功/失败/取消/回滚） | **PASS** | `result-ok`、`result-error`（含回滚与恢复指引）、`result-error-reserved`、`result-cancel` 四张真实页面 |
| 12 | 18 屏逐屏真实视觉证据 | **18/18 PASS** | `menu-coverage-round2-20261203.json`；每屏原始 PTY + pyte 文本 + PNG |
| 13 | 40/80/120 列 × 24/40 行 | **PASS** | `home-responsive-{40x24,40x40,80x40,120x24,120x40}.png` |
| 14 | 六语首页 + 六语结果页 | **PASS** | `home-{zh,fr,fa,ru,ko}-80x24.png`、`result-cancel-{zh,fr,fa,ru,ko}-80x24.png` |
| 15 | `NO_COLOR` / `ASCII` 模式 | **PASS** | `png-backgrounds.json`：彩色 4–6 种单元格背景，`NO_COLOR` 与 ASCII 各 1 种；`home-ascii-*` 无制表符 |
| 16 | ANSI 背景确实被绘制（像素级） | **PASS** | `png-backgrounds.json` 逐单元格比对，37 张 PNG `failures: 0`；成功页出现 ANSI 256 色 `#005f00` |
| 17 | 证据脱敏（share URI / UUID / 邮箱 / Reality 公钥） | **PASS** | `build_index.py --redact`：9 个捕获文件被就地脱敏，索引复扫 `redaction: clean`；证据内无 `me@hey.run` |
| 18 | 六语目录完整性 | **PASS** | `i18n/gap-classification.json`：549 条消息 6 语全部非空（`catalogIncomplete: 0`） |
| 19 | 动态拼接的菜单 key 是否真的存在 | **PASS** | 18 个运行时 key（7 分类 + 4 维护组 + 4 上行 + 3 守策）六语齐全，18/18 |
| 20 | `check_go_user_messages.py` 归类 411 条、不降门槛 | **PASS**（归类）/ **OPEN**（清零） | 仍为 411，与基线一致；分类 263 机器行 / 83 真实缺口 / 33 仅版式模板 / 29 参数错误。83 条**全部不在菜单渲染路径** |
| 21 | CLI 子命令英文叙述句本地化 | **OPEN** | 83 条集中在 `xray.go` 17、`stats.go` 12、`fail2ban.go` 9、`xrayblock.go` 9、`cert.go` 8 等；菜单失败时会回显子命令 stderr，中文界面仍可能看到英文 |
| 22 | `translate_go.py --check` | **PASS** | 干净检出 + `golang:1.27.4`：`Go catalog validated: 549 messages` |
| 23 | Actions 增量翻译 / 缓存复用 / 失败不覆盖 / 二次无 diff | **BLOCKED** | 无 `AI_API_KEY`、无 `LIBRETRANSLATE_URL`；未在证据中记录任何密钥 |
| 24 | `gofmt` / `go build` / `go vet` / `go test ./...` | **PASS** | `gates/go-gates.log`，干净检出，rc=0 |
| 25 | 冻结候选可复现 | **PASS** | 干净检出重建 = `3c6e0226…`；`go version -m` 显示 `vcs.revision=3e45358f…`、`vcs.modified=false` |
| 26 | 证书状态页排版（CLI 输出内联） | **OPEN** | `cert-status-80x24.png`：状态行直接打在菜单框下方且页脚重复 |
| 27 | 宽屏（120 列）分栏利用 | **OPEN** | `home-responsive-120x40.png`：内容仍单列，右侧留白 |
| 28 | 波斯语真实终端 RTL | **BLOCKED**（终端能力） | PTY 无 bidi；已附标注过的 `fa-rtl-reference-*.png`，不声称解决 |
| 29 | 独立只读 QA + 负责人视觉签收 | **OPEN** | 本轮仅开发侧只读复核（`visual-review-round2-20261203.md`） |
| 30 | 推送授权分支 + 精确 HEAD 的 CI | **PASS** | 见文末「推送与 CI」 |

## 阶段汇总

| 阶段 | 内容 | 结果 |
|---|---|---|
| A | 旧版接管 → 迁移阶梯 → 回滚 | 15 / 0 |
| B–C–D | 加用户 / 传输域名 / 端口 | 27 / 0 |
| E–F | GeoData / 组件更新 | 18 / 0 |
| G | 真实 ACME 续期 | 33 / 0 |
| H | 18 屏 + 响应式 + 六语 + 配色 | 48 / 0 |
| **合计** | | **141 / 0** |

## 本轮未覆盖（明确声明，不用历史结论冒充）

- 上一轮 86 项 closeout（双入站、UUID 轮换、备份恢复、字节级回滚）未整体重跑；本轮只重跑与三处改动相关的链路。若要最终签收，应按报告 §9 的命令组再加跑一次全量 closeout。
- `.233`、`.87` 两台未参与，也未做任何修改。
