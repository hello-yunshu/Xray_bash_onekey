# 第二阶段交接：冻结候选与独立验收

| 边界 | SHA |
| --- | --- |
| 产品源码（冻结，不可动） | `3e45358f4530143769224897a56184275bdef7e4` |
| 原始产品交付 HEAD（第一阶段） | `673546ca9c9222d9f854bc2f9e18b01f533a6688` |
| 新验收交付 HEAD（第二阶段，仅证据/工具/说明） | `505c1f8bf`（`505c1f8bf` 之后若还有提交，也只是本文件的承载提交，产品源码与候选哈希不变） |

分支：`work/go-hardening-parity-20261119`（唯一授权分支）。本文件是交接主入口；四份配套文档各自成篇，不重复正文。

| 配套文档 | 内容 |
| --- | --- |
| `screen-semantics-round2-20261203.md` | 18 屏逐屏语义表、五个重点追问的逐条回答、120 列结论 |
| `reverify-round2-20261203.md` | 可复制执行的独立复验包（构建、容器、五组复跑、定向重截） |
| `defects-round2-20261203.md` | 7 条产品缺陷 / 7 条证据缺陷 / 4 条外部阻断 |
| `evidence/business/terminal-round2-20261203/i18n/i18n-ledger-round2-20261203.md` | 411 行 i18n 账与"菜单显示 vs stderr 回显"区分 |

---

## 1. 冻结对象

| 项 | 值 |
| --- | --- |
| 产品源码 SHA | `3e45358f4530143769224897a56184275bdef7e4` |
| 交付 HEAD | `673546ca9c9222d9f854bc2f9e18b01f533a6688` |
| 候选 `idleleo` | `3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7`（17,977,490 B） |
| 候选 `idleleo-recover` | `f3f2480ace8e936f6c7a8f378a50e469efdbf89c55152e5177df066995843449`（8,536,014 B） |

候选哈希本轮**重新独立验证**过（不是引用旧记录）：在 `~/codex-accept-20261204/` 下从远端重新 clone、`checkout 3e45358f4`、用钉住摘要的 `golang:1.27.4` 构建，两个哈希与冻结值逐位相同。

`~/xray-go-work/repo` 仍在 `c2c7146f4d5cc8ac976cae364b6d63440c0de8d9`（`c2c7146f Expose configured certificate renewal in the certificate menu`），**不是冻结源**，任何复验都不要读它的工作树。它只被我用来 `git fetch` 过（未改动工作树）。

## 2. 入口与依赖（可全部从已提交文件恢复）

五个宿主启动器与它们的 in-container 脚本、四个 Python 工具都在仓库里，路径统一为
`docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/business/terminal-round2-20261203/`：

| 文件 | SHA-256 |
| --- | --- |
| `run_phase_a.sh` | `4cf3503db0e9d0742ea195a2065843784322aecfe158ae0ec5419cacba9dc210` |
| `run_phase_bcd.sh` | `7eb45c9639bf91d60d5ca4b3c3057062ea465acd5dd823541c0c068976b3d6e8` |
| `run_phase_ef.sh` | `282eb1cea0d2952bfa632c6bb1b074c4429aaa538d339a0d790d4cda650fffc6` |
| `run_phase_g.sh` | `73abc037148cad9df3903edf0d73e2ad64286f082a159e774adae3b139c39947` |
| `run_phase_h.sh` | `ddc7c95f5f92c8cb5cb4322fe8bcd581d1633ba96d8aa0e95ea97b65b3239f8b` |
| `phase_a_inside.sh` | `9b95609eb4755a6948354972f063b8b2ed0ee3225b3dcf59b569fb1c32d584d5` |
| `phase_bcd_inside.sh` | `168c2001c83de06569aa1839e1aaca259ae1b45ec8e3da85e770bde99feee536` |
| `phase_ef_inside.sh` | `675c9e570d33968772f585a1f42c18fdc99cfd30c661de948966583a6e299b81` |
| `phase_g_inside.sh` | `88766cb1d4f291ec170ca28f05665177567bafc5f71368c3b8684468e4bd61d2` |
| `phase_h_inside.sh` | `61b01874d7941abea85b25847832a69d0366aacbbea0b2d576555aaf21095687` |
| `pty_capture.py` | `708341b706b974c607feef7ea595990d2ef412fe1bbf787516c1f24d3d7de75d` |
| `pty_render.py` | `cb05fad6eb9e92bae7bb091e6dce40de83d3d66a1f8fda8dcd517524150e16f9` |
| `png_cell_check.py` | `69387b01232892e57a385b94b61aeacd2e8075050f66db89e00ce065903a148e` |
| `rtl_render.py` | `42dfcc523f5e5a053d42cd1aaf2f0c04c536faea0929da9fec176946a9688531` |

远端副本在 `~/xray-go-work/round2/`（同一批文件），但**恢复路径以仓库为准**：`git checkout 673546ca9 -- <上面的路径>`。宿主上没有"只此一份"的脚本，也没有靠环境变量隐式注入的状态。

启动器实际读取的输入（都可覆盖，且都在启动时打印）：

| 输入 | 默认值 | 覆盖方式 |
| --- | --- | --- |
| 候选 | `$HOME/xray-go-work/build/idleleo` | `PHASE_BIN` |
| 运行镜像 | `idleleo-e2e:24.04`（`sha256:671198e1…`，由 `tests/e2e-diff/image/Dockerfile` 构建） | `IDLELEO_PHASE02_IMAGE` |
| 测试用 Xray | `<repo>/tests/go-parity/.cache/xray-linux-amd64/xray`（`e87bce58…`） | 复制到独立目录后改挂载 |
| Nginx 预置包 | `~/.cache/xray-audit/nginx/2026.10.15.7679`（3 文件 / 8.9 MB） | `IDLELEO_NGINX_CACHE` |
| 证据目录 | `~/xray-go-work/evidence/round2/phase-<x>/` | 见 `reverify` §2 |
| 渲染 venv | `~/xray-go-work/venv`（pyte + pillow） | 自建 venv 等价 |

挂载与清理范围：候选只挂到 `/opt/candidate/idleleo:ro`，**从不**挂到 `/usr/bin/idleleo`；容器 `--privileged --cgroupns=host`，所有改写 `/usr/bin/idleleo`、`/usr/local/bin/xray`、systemd unit 的动作都只发生在容器内；`trap cleanup EXIT` → `docker rm -f $NAME`。每个启动器打印 `host: candidate=… sha256=…`，in-container 第一步再校验一次挂载进来的候选哈希，任何一步不符即中止。

## 3. 构建（完整命令）

```bash
git clone -q --no-checkout https://github.com/hello-yunshu/Xray_bash_onekey.git "$WORK/repo"
cd "$WORK/repo" && git checkout -q 3e45358f4530143769224897a56184275bdef7e4
docker run --rm -v "$PWD:/src:ro" -v "$WORK/out:/out" -w /src \
  golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 \
  sh -c 'git config --global --add safe.directory /src &&
         CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo ./cmd/idleleo &&
         CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo-recover ./cmd/idleleo-recover'
```

关键点：`GOARCH=amd64`（宿主同架构，未跨架构）、`CGO_ENABLED=0`、`-mod=vendor`（依赖全部来自 `vendor/`）、`-trimpath`、VCS 戳默认开启；`safe.directory` 必须设，否则容器内 root 读宿主 uid 的 `.git` 会 `error obtaining VCS status: exit status 128` 直接失败——这一步我在实测中踩到了，写进包以免 Codex 重复。

`go version -m out/idleleo` 实测输出：`go1.27.4`、`path github.com/hello-yunshu/Xray_bash_onekey/cmd/idleleo`、`mod … v0.0.0-20261203120231-3e45358f4530`、`build -trimpath=true`、`CGO_ENABLED=0`、`GOARCH=amd64`、`vcs=git`、`vcs.revision=3e45358f…`、`vcs.time=2026-12-03T12:02:31Z`、`vcs.modified=false`。

**一个必须说清的哈希事实**：在 `673546ca9` 上按同样命令构建得到 `c8476451…` / `2dd3e9ba…`，与冻结值不同。原因不是源码变了，而是 `vcs.revision`/`vcs.time` 被嵌进二进制——`3e45358f4..673546ca9` 唯一非文档改动是 `.github/test/test_color_output.py`（不参与构建）。用 `-buildvcs=false` 对两个提交各构建一次，两者都得到 `8f111d6b…` / `60a5accf…`，逐位相同。所以：**复现冻结候选必须在 `3e45358f4` 上构建**；在交付 HEAD 上构建请用 `-buildvcs=false` 对比 `8f111d6b…`。

## 4. 断言对账（141/0 的计数基础）

原始日志里的 `PASS` 行比台账多 5 条，因为每个阶段都有一条夹具预置断言 `manager metadata written`（`phase_a_inside.sh:240`、`phase_bcd_inside.sh:94`、`phase_ef_inside.sh:44`、`phase_g_inside.sh:72`、`phase_h_inside.sh:95`）。它证明"夹具装好了"，不证明产品行为，所以单列：

| 阶段 | 原始 `PASS` | 夹具预置 | 记账断言 | `FAIL` |
| --- | --- | --- | --- | --- |
| A 迁移接管与回滚 | 16 | −1 | **15** | 0 |
| B/C/D 传输与端口 | 28 | −1 | **27** | 0 |
| E/F GeoData 与组件 | 19 | −1 | **18** | 0 |
| G ACME 续期 | 34 | −1 | **33** | 0 |
| H 界面矩阵 | 49 | −1 | **48** | 0 |
| 合计 | 146 | −5 | **141** | **0** |

全部 141 条绑定同一个候选 `3c6e0226…`：每个启动器先打印候选哈希，容器内再校验一次，证据目录里 `phase-*-run.log` 首行即该哈希。

### 4.1 Phase H 那轮被打断的运行

- 2026-12-03 23:31（+0800）测试机重启（`who -b` 显示 `system boot 2026-12-03 23:31`），当时 Phase H 正在跑，进程被杀。
- 中断轮用的目录与成功轮**同一路径**（`~/xray-go-work/evidence/round2/phase-h/`），已被复跑覆盖。核查结果：该目录下**没有任何早于重启时刻的文件**（全部文件 mtime 在 00:12–00:15），`find -newermt "22:00" ! -newermt "23:32"` 返回空。也就是说中断轮没有可引用的产物。
- 因此台账只引用完整轮：`phase_h_inside.sh` 复制入目录 00:09:02、首帧 00:10:37、末帧 00:15:0x、`phase-h-run.log` 落盘 00:15:21（均为 2026-12-04 +0800）；`captures=37, failures=0`。
- 结论写法：**Phase H 只有一轮完整运行被引用；中断轮不可引用、也无残留可核对**。这不是"隐藏一次失败"，而是把它明确标注为不可用。

## 5. 18 屏映射（三处纠正 + 一处不存在）

完整表在 `screen-semantics-round2-20261203.md`，这里只列必须纠正的口径：

1. **`add-user` 不是输入页**，是确认页（`Add a user… / Target: visual-user / Confirm action ›`）；输入页在同一次运行里被走过但没单独收帧。
2. **`add-user-confirm` 不是确认页**，是结果页（`COMMITTED` + `✓ Configuration committed.` + `! Client connection was not verified.` + `Next: …`）。
3. **`result-ok` 不声称客户端可用**：页面明写 `Configuration committed; client connection not verified.`。"客户端已复验"是验收侧结论（`probe: port=10809 http=301 bytes=167` + `PASS the client carries traffic on the new port`），两者不能混为一句。
4. **`result-partial` 这一屏不存在**：产品没有第五种结果状态。"部分成功"的语义落在加用户结果页（`✓` 与 `!` 并存 + 下一步），端口结果页则另给一句 `Update the client connection information.`——两者措辞不同源，已登记为缺陷 P4。

其余核对结论：`result-error` 的回滚是实测的（配置端口仍 443、节点仍可服务）；`result-error-reserved` 在确认前即被 9443 预检拒绝；`home-ascii` 确为 40×24（384×504 px、最大宽 28 列、`-`/`[OK]`/`>` 的真空 ASCII 降级）。

## 6. i18n 411 条的对账

```
411 = 408 带 file:line 的规则投诉 + 3 条无行号的动态键前缀投诉（menu.category./menu.policy./menu.upstream.）
408 = machine-key-value 263 + format-only-template 33 + real-gap 83 + usage-error 29
```

本轮新增**逐行账**（`i18n/i18n-gap-ledger.csv`，411 行 × 9 列），每行带文件、行号、字面量、桶、以及回连 Go 源码判定的输出端：`stdout 320 / stderr 35 / error-value 56`（错误值经 `fail()` 走 `opts.Err`）。83 条真实缺口分布为 **27 条 stdout、24 条 stderr、32 条 error-value**，且 **`internal/cli/menu.go` 里一条都没有**——菜单页文案全部走 catalog，83 条都落在保留英文的高级 CLI 子命令面。

两件事必须分开说：**549 条 × 六语全非空**只证明"已进 catalog 的文案是完整的"（`catalogIncomplete: 0`，18 个运行时拼接键 `dynamicKeysMissing: 0`），不能证明运行时全覆盖；全覆盖结论要靠"catalog 完整 + 411 行账分离出未进 catalog 的部分 + 屏幕抽查无英文残留"三者合并。屏幕抽查：`home-{zh,fr,fa,ru,ko}` 与 `result-cancel-{zh,fr,fa,ru,ko}` 用英文关键词表扫描，除法语本身写作 `Maintenance et mises à jour` 外零命中。

翻译阻断（不涉任何密钥值）：本分支 `go-i18n.yml` 5 次运行全部只跑 `translate_go.py --check`，从未真实生成；真实生成需要 `LIBRETRANSLATE_URL` / `LIBRETRANSLATE_API_KEY`，而 `gh secret list` 中没有这两个名字（只有 `AI_API_KEY`、`RELEASE_AUTOMATION_TOKEN` 与两把 Ed25519 密钥）。

## 7. 证据索引、门禁与 CI

**索引**：`evidence-index-round2-20261203.json`，385 个文件、`redaction: clean`。独立复核：磁盘文件 385 = 索引条目 385，无遗漏、无多余、逐文件 SHA-256 零不符。脱敏覆盖 UUID、`vless://`、邮箱、Reality `public-key`/`short-id`、绝对家目录路径。（另修了一处自引用缺陷：索引此前会把上一版索引本身纳入条目，导致恒有 1 条哈希不符；`build_index.py` 现在跳过输出文件自身。）

**门禁**：`python3 .github/test/test_color_output.py` → `79 passed, 0 failed`；ANSI 清单 `total=345476, production-risk=0, docs=0`。

**CI（交付 HEAD `673546ca9`）**：7 个不同 workflow，**8 条成功 run 记录**——多的那条是 Privacy Guard 同时对 `push` 与 `pull_request` 各触发一次（`47155025726` push、`47155069535` pull_request），同一 SHA、同为 success。

| workflow | run |
| --- | --- |
| Privacy Guard（push） | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155025726 |
| Privacy Guard（pull_request） | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155069535 |
| Go parity stage gate | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155069572 |
| Go real-root change acceptance (container) | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155069591 |
| Go preview qualification (NOT FOR RELEASE) | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155069608 |
| Test Install | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155069627 |
| Go CLI catalog | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155069679 |
| Go production parity release qualification | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47155069684 |

历史不抹平（每个提交单独记）：

| 提交 | 结果 | 说明 |
| --- | --- | --- |
| `11a6dbb59` | 红 | Privacy Guard 242 处家目录路径（`47149191601`）；Go parity stage gate 证据卫生失败（`47149191724`）；另两条被新推取消 |
| `d9ba304a0` | 红 | Test Install / security-regression `78 passed, 1 failed`（`47149700863`），失败项是 ANSI 分类把我新增的 `phase-{g,h}` PTY 判成 `production-output-risk` |
| `df10677a8` | 全绿 | 改为按目录后缀 + 采集器文件名分类（`terminal-evidence` / `test-fixture`），7 workflow 8 记录全绿 |
| `a29341477` | 取消 | 紧跟其后的推送取代了它，只剩一条 Privacy Guard `cancelled` |
| `704f33e66` | 部分红→绿 | Test Install 的 `security-regression` 在 `sudo -E bash .github/test/test_install_top_level_refusal.sh` 处退出 1 且无测试输出（`attempt 1`），`gh run rerun --failed` 后 job 与 `release-gate` 通过（`attempt 2`，run `47152894860`）。这是 runner 抖动，如实记录、未隐藏 |
| `673546ca9` | 全绿 | 上述 8 条记录 |

## 8. 缺陷（详见 `defects-round2-20261203.md`）

产品侧 7 条，全部带候选、源码位置、复现键串、预期、实际、屏幕证据：

| 编号 | 摘要 | 严重度 |
| --- | --- | --- |
| P1 | 端口变更预览不给旧/新连接 URI（GOAL.md:68） | P1 |
| P2 | 同一预览页族在直连/Nginx 两种拓扑下信息密度不一致 | P2 |
| P3 | 证书状态页状态文本无页面框架 + 重复页脚（`menu.go:567` + `:2528`） | P2 |
| P4 | "客户端未验证"的下一步措辞两条业务线不同源 | P3 |
| P5 | 取消结果页缺标题与标准页脚（`menu.go:531-541`） | P3 |
| P6 | 证书续期确认把长问句塞进选项行，`0 Cancel` 缩进错位（`menu_components.go:319`） | P3 |
| P7 | 中文首页 ASCII 冒号与全角冒号混用（`menu.go:1734/1791/1798/1801`） | P3 |

证据侧 7 条（E1–E7）为本轮验收自身问题，均已在第二轮内修正并留档。外部阻断 4 条（X1 翻译凭据、X2 无 bidi 终端、X3 Windows Terminal/手机 SSH 未实测、X4 `AGENTS.md` 全仓不存在）——`GOAL.md` 第 19 行确实要求核对该文件，`git log --all -- AGENTS.md` 与 `find` 计数均为 0，按契约记为过程缺口，不影响候选。

有一条要特别标注为**非缺陷**：`result-ok` 不声称客户端可用是契约要求（GOAL.md:70）。若第三阶段把它改成"客户端已验证"，等于让产品在未验证时撒谎，属回归。

## 9. 可独立复验 vs 外部阻断

**可独立验证（Codex 在同一台 Ubuntu 上能自己跑出来）**：候选哈希、构建溯源与 `vcs` 信息、A/B/C/D/E/F/G/H 全部断言、回滚后配置比对、新端口客户端流量、ACME 指纹/序列号/签发者变化与 TLS 校验、零写入三条路径、18 屏显示与逐格像素、索引与脱敏、CI 结论。

**外部阻断（给了可核对的原因）**：真实增量翻译（缺两个 libretranslate 凭据名，已列出）、RTL 视觉签收（无 bidi 终端，参考图明确标注非产品证据）、Windows Terminal/手机 SSH（无设备）、`AGENTS.md`（仓库本就没有）。

## 10. 本轮新增/修改的文件

| 文件 | 性质 |
| --- | --- |
| `screen-semantics-round2-20261203.md` | 新增，18 屏语义对账 |
| `reverify-round2-20261203.md` | 新增，独立复验包 |
| `defects-round2-20261203.md` | 新增，缺陷登记 |
| `evidence/…/terminal-round2-20261203/i18n/i18n-ledger-round2-20261203.md` | 新增，i18n 账说明 |
| `evidence/…/terminal-round2-20261203/i18n/i18n-gap-ledger.csv` + `-summary.json` | 新增，411 行逐行账 |
| `evidence/…/terminal-round2-20261203/gap_ledger.py` | 新增，可重跑分类器 |
| `evidence/…/terminal-round2-20261203/evidence-index-round2-20261203.json` | 重建，385 文件、脱敏干净 |
| `menu-coverage-round2-20261203.json` | 修改，纠正 3 处屏名语义 + 补 `gaps`（`port-preview` 由 PASS 改 GAP） |
| `handoff-round2-20261203.md` | 新增，本文件 |

## 11. 新验收交付 HEAD 的 CI（`505c1f8bf`）

这一轮是纯文档/工具改动（`git diff --stat 673546ca9 505c1f8bf -- . ':!docs'` 为空），产品源码与两个候选哈希不变。8 条运行记录 = 7 个 workflow + Privacy Guard 的 `push` 事件，全部 success：

| workflow | 事件 | run |
| --- | --- | --- |
| Privacy Guard | push | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160189215 |
| Privacy Guard | pull_request | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160228842 |
| Go parity stage gate | pull_request | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160228860 |
| Go real-root change acceptance (container) | pull_request | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160228785 |
| Go preview qualification (NOT FOR RELEASE) | pull_request | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160228796 |
| Go CLI catalog | pull_request | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160228798 |
| Test Install | pull_request | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160228913 |
| Go production parity release qualification | pull_request | https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/47160228920 |

一个可观察的差异（不是问题，但交接要说清）：纯文档推送时，除 Privacy Guard 外的 workflow 没有产生 `push` 运行（路径过滤），而 `pull_request` 侧 7 个全部触发。所以"7 workflow / 8 run 记录"这个结构在两次提交上一致，只是多出来的那条从 `pull_request` 换成了 `push`。
