# 终端产品化第二阶段报告（Go 菜单接管与开发）· 2026-12-03

授权分支：`work/go-hardening-parity-20261119`（唯一推送目标，无 force push、未合并 main、未打 tag、未发布、未触碰生产 VPS）
接管锚点：`c2c7146f4`
本轮源码提交：
- `b76bc3dd8` 让旧版迁移阶梯在菜单里真正可执行（recovery / validator / export / 双入口横幅）
- `3dffc0db1` 端口与传输/域名编辑不再丢掉已有用户
- `3e45358f4` GeoData 结果改为对"任务真正写入的目录"取证

**冻结候选**：`3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7`
来源：`3e45358f4530143769224897a56184275bdef7e4` 的**干净检出**（`vcs.revision=3e45358f…`、`vcs.modified=false`），`CGO_ENABLED=0 go build -mod=vendor -trimpath ./cmd/idleleo`，`golang:1.27.4`，linux/amd64。
配套 `idleleo-recover`：`f3f2480ace8e936f6c7a8f378a50e469efdbf89c55152e5177df066995843449`。

结论：**功能面 GO，产品面 NO_GO**。菜单侧八类任务（接管回退、加用户、传输/域名、端口、GeoData、组件更新、真实证书续期、18 屏视觉）全部有真实运行证据且 0 失败；仍有三项未关闭：证书状态页把 CLI 原始输出直接打在菜单下方、宽屏不分栏、波斯语在无 bidi 终端只能显示逻辑顺序。这三项都不影响业务正确性，但影响"可以交付给最终用户"的判断，因此不建议就此签收。

## 1. 工作区与前置核对

- `git fetch` 后本地 `work/go-hardening-parity-20261119` 与 `origin` 一致于 `c2c7146f4`；只在该分支提交与推送。
- **`AGENTS.md` 在本仓库不存在**（连续第三轮确认）。改为读取 `GOAL.md` 与本任务包其余契约文档；不影响本轮结论，但这是流程缺口，应在主仓补齐。
- 带入的未提交工作全部保留：PTY 单元格背景渲染器（`evidence/business/terminal-final-20261203/tools/pty_render.py` 的 `cell_colors` 改造）与 `visual-review-20261203.md` 的追加段落，均随本轮一起提交。
- 远端环境：`192.168.3.223`（Ubuntu，6 核 / 5.9 GB）。`.233` 不可达、`.87` publickey 拒绝，两台均未做任何修改。

## 2. 环境

| 项 | 值 |
|---|---|
| 主机 | Ubuntu `ubuntu-lts`，linux/amd64，6 核，5918 MB 内存 |
| Docker | 29.x，基础镜像 `idleleo-e2e:24.04` `sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a` |
| Go | `golang:1.27.4`（`go1.27.4 linux/amd64`） |
| Xray | `26.11.9`（`676eaf6`，go1.27.3），二进制 `e87bce58…` |
| Nginx | `2026.10.15.7679`（由 `ResolveFromCache` 供给，仅在阶段 A 夹具需要） |
| ACME | `ghcr.io/letsencrypt/pebble`，独立 docker 网络 + `--add-host node.local:<node ip>`，**未开启 `PEBBLE_VA_ALWAYS_VALID`** |
| Python | venv 内 `pyte` + `pillow`，另装 `python-bidi` / `arabic_reshaper` 仅用于生成标注过的 RTL 参考图 |

本机（macOS）只做源码编辑、`git`、证据整理与渲染器代码；构建、Docker、PTY、截图渲染全部在远端完成。

## 3. 本轮修复的三处真实缺陷

每条都先复现、再改、再用真实运行回归；证据在 `evidence/business/terminal-round2-20261203/`。

### D1 迁移阶梯在菜单里跑不通（`b76bc3dd8`）

- 复现：菜单 `6 → Migration → 1` 选完候选与恢复目录后，`prepare` 报缺少 `--recovery`，`validate` 不传 `--xray/--nginx`，`rollback` 直接报 `--export is required`，整条阶梯只在 CLI 里能走。
- 修法：`internal/cli/menu_migration.go` 增加 `menuMigrationRecovery/Validator/Nginx` 探测（同级 `idleleo-recover`、已安装 `/opt/idleleo/recovery/idleleo-recover`、`/usr/local/bin/xray`），prepare 传 `--recovery` 并在缺失时本地拒绝（新增 `menu.migrate.prepare.noRecovery` 文案），validate 传 `--xray/--nginx`，rollback 先 `metadata export --out …/rollback-export.json` 再 `deactivate --export`；首页加双入口横幅（`menu.home.dualEntry`，COMMITTED/ROLLED_BACK 后不再提示）。
- 回归：阶段 A 15/0，见 §4.1。

### D2 改端口或改传输/域名会丢掉已有用户（`3dffc0db1`）

- 复现：多用户节点上把 443 改 8443，`xraycfg.EditRuntime` 拒绝：
  `refusing to rewrite "inbounds[0].settings.clients": regeneration would change a field …`。
- 根因：运行态重生成只按模板重建 clients，节点上后来新增的用户不在模板里。
- 修法：`internal/xraycfg/edit.go` 新增 `preserveLiveClients(liveRaw, newRaw, identityChange, spec)`，按"协议 + 入站序号"匹配 VLESS 入站、保留线上 clients；身份重写只作用于第 0 号入站的 `req.UUID`；`cloneJSON` 用 `UseNumber` 避免数字精度漂移。新增 `TestEditKeepsUsersAddedAfterInstall`。
- 回归：阶段 B/C/D 27/0，其中"新用户加完后改 SNI，旧用户仍通、新名字生效"与"443→8443 后原用户仍通"都是真实客户端验证。

### D3 GeoData 刷新永远"没有变化"（`3e45358f4`）

- 复现：菜单 `6 → 2 → 3` 跑完报 `No GeoData file changed on disk`，但磁盘上文件其实换了。
- 根因：菜单快照去读 `/usr/local/share/xray`，而定时任务按 `schedule.json` 的 `geodataDir`（`etc/idleleo/share/xray`）写。
- 修法：导出 `schedule.LoadConfig`，快照按配置目录读取，缺失时回落 `GeodataDirRel`。
- 回归：阶段 E/F 18/0，`geoip.dat` 字节与本地发布源 sha256 完全一致。

## 4. 阶段证据（全部在冻结候选 `3c6e0226…` 上重跑）

每个阶段都在一次性 systemd 容器里跑：真实安装、真实 systemd、真实 Xray、真实数据面探测（经 SOCKS5 访问固定公网 IP，避开宿主 DNS 与 `finalrule` 对回环/私网的拦截）。

### 4.1 阶段 A：旧版接管 → 迁移阶梯 → 回滚（15 通过 / 0 失败）

真实 `install.sh` 夹具 + 真实 cron 行 + 真实旧版入口。断言链：

1. 旧版 Xray 监听 443、入口是 Bash 脚本、客户端能出网（基线）。
2. 菜单 `m → 6 → 4 → 1 → 2` 走 prepare（`PREPARED`）→ validate（`VALIDATED`）→ activate（`COMMITTED`）。
3. 入口切换到 Go 管理器、安装候选二进制、旧脚本备份、原生调度器接管项目 cron（移除 2 条、保留 `auto_update.sh`/`ssl_update.sh`）、运行配置字节未变、服务仍 active、客户端仍出网。
4. 回滚：入口还原为 Bash 脚本、**脚本字节级一致**（sha256 `b754d9d9…`）、服务 active、客户端仍出网。

### 4.2 阶段 B/C/D：加用户、传输/域名、端口（27 通过 / 0 失败）

- 加用户：菜单真实新增 `e2e-bob` → 出现新分享链接 → 新用户真实出网 → **原用户不受影响**。
- 零写入负向：取消确认页、Ctrl-C、EOF 三次都让运行配置 sha256 与操作前逐字节一致（三次分别断言）。
- 传输/域名：改伪装名到 `staticview.microsoft.com` → 配置记录新名 → 服务 active → 新名字的客户端出网、**旧名字的客户端被拒**（这是"改名生效"的反向证明）。
- 端口：443→8443 → 监听跟随、旧端口关闭、服务 active、新端口客户端出网；再把端口指向被占用端口 → 配置不变、仍在 8443、服务与客户端均不受影响。

### 4.3 阶段 E/F：GeoData 与组件更新（18 通过 / 0 失败）

- GeoData：本地源发布真实文件与 `.sha256sum` → 菜单刷新 → `geoip.dat`/`geosite.dat` 字节与发布源 sha256 一致；随后投毒发布源 → 刷新被拒且旧文件保留。
- 组件更新：本地 manifest 指向真实 Xray 制品 → 菜单更新 → 摘要校验、备份落 `etc/idleleo/backup/xray-*`、服务 active、客户端仍出网；错误摘要与降级版本都被拒且**已安装制品未被改动**。

### 4.4 阶段 G：真实证书续期（33 通过 / 0 失败）

隔离 Pebble CA，**真实 HTTP-01**：Pebble 实际去 `http://node.local:5002/.well-known/acme-challenge/…` 取文件并置 `VALID`（日志 `Attempting to validate w/ HTTP` → `authz … set VALID`）。

| | 旧证书（自签、20 天） | 新证书（Pebble 签发） |
|---|---|---|
| sha256 | `1740B4C8BD30C0FB…` | `5134C6787AEB5CD0…` |
| serial | `13DE20E2836B4F53…` | `0D40960A84064DA8` |
| issuer | `CN = node.local` | `CN = Pebble Intermediate CA 394bdf` |
| notAfter | 2026-12-23 | 2027-03-03（90 天） |

同一条链上的断言：

- `xray cert renew --dry-run` 报 `state=due` 但**不动文件**（dry-run ≠ 续期）。
- 菜单 `4 → 6 → 1` 完成续期：指纹/序列号/签发者全变、`.managed-by-idleleo` 归属标记写入、Xray 被重启（`ActiveEnterTimestamp` 变化；`NRestarts` 在该容器里不计数，故以时间戳为准）、服务 active、客户端仍出网。
- 用新证书另起 TLS 监听做握手：`openssl s_client -CAfile <Pebble root> -verify_return_error` 通过，`Verify return code: 0 (ok)`，服务端指纹 = 续期后指纹。
- 90 天新证书再跑一次 → 报"未到期"，指纹不变、服务不重启（未到期 ≠ 续期）。
- 把 ACME 目录指向 `https://127.0.0.1:1/dir` 再跑 → 报失败、旧证书与 serial 原样、服务仍 active、写入 `etc/idleleo/alerts/cert-renew.json`（失败 ≠ 静默）。

### 4.5 阶段 H：18 屏 + 响应式 + 六语 + 配色（48 通过 / 0 失败）

37 次独立 PTY 采集，37 张 PNG 全部通过逐单元格背景像素校验（`failures: 0`）。逐屏映射见 `menu-coverage-round2-20261203.json`，视觉结论见 `visual-review-round2-20261203.md`。要点：

- 18 屏覆盖：健康首页、故障首页（真实停服务）、旧版接管首页、未安装首页、用户列表/选中态、加用户输入页与结果页、删用户预览、端口预览、成功结果页（客户端页外复验）、失败结果页（真实回滚 + 恢复指引）、预检拒绝结果页、取消结果页、维护分组、语言切换、证书页、续期确认页。
- 响应式：40×24 / 40×40 / 80×40 / 120×24 / 120×40 全部无截断、无溢出。
- 配色：彩色屏 4–6 种单元格背景（含 ANSI 256 色 `#005f00`）；`NO_COLOR` 后只剩 1 种；ASCII 模式 1 种且无制表符。
- 六语：`en/zh/fr/fa/ru/ko` 首页 + 六语取消结果页，均完整。

## 5. 六语 i18n 归类（不降门槛）

`check_go_user_messages.py` 仍为 **411 条 GAP，与基线一致，未放宽任何规则**（`evidence/business/terminal-round2-20261203/i18n/check-user-messages.log`）。新增 `gap_classify.py` 把它分类而不是笼统引用：

| 类别 | 条数 | 含义 |
|---|---|---|
| `machine-key-value` | 263 | `freedBytes=%d`、`timerActive=%t` 之类脚本解析的机器行 |
| `real-gap` | 83 | 非菜单子命令里的英文叙述句（`xray.go` 17、`stats.go` 12、`fail2ban.go` 9、`xrayblock.go` 9、`cert.go` 8 …） |
| `format-only-template` | 33 | 只有 `"%s: %v\n"` 这类版式模板，正文来自 `i18n.T` |
| `usage-error` | 29 | `usage:` / 参数校验错误 |

- **83 条真实缺口全部不在菜单渲染路径**：`menu.go` 的 22 条 GAP 全部落在 `format-only-template`（正文已本地化），没有任何一条人类可读句子直出。也就是说菜单面（本次产品化的对象）六语是完整的，缺口在 CLI 子命令输出，且菜单在失败时会把子命令 stderr 回显（`menuFailureDetail`），所以这些英文句子在中文界面下仍可能出现——已在台账记为 OPEN。
- 检查器对三个动态前缀（`menu.category.` / `menu.upstream.` / `menu.policy.`）报"未知 key"，因为它只能做静态字面量匹配。`gap_classify.py` 改为逐个验证运行时真正拼出来的 18 个具体 key（7 个分类 + 4 个维护分组 + 4 个上行类型 + 3 个守策），**18/18 在六语中全部存在且非空**。
- 目录侧：549 条消息，6 种语言**全部非空**（`catalogIncomplete: 0`）。本轮新增 8 个 key（`menu.home.dualEntry`、`menu.home.dualEntryHint`、`menu.migrate.prepare.recovery`、`menu.migrate.prepare.noRecovery`、`menu.migrate.rollback.exportFailed`、`menu.migrate.validate.noValidator`、`menu.edit.result.uncommitted`、`menu.edit.result.failedNext`）已全部补齐六语，未产生新的 GAP。
- `translate_go.py --check`：容器内通过（干净检出，`gates/go-gates.log` 同目录 `i18n`）。
- **Actions 侧增量翻译 / 缓存复用 / 失败不覆盖 / 二次无 diff 仍为 BLOCKED**：环境没有 `AI_API_KEY`、也没有 `LIBRETRANSLATE_URL`，无法在不泄露凭据的前提下跑通（本报告与所有证据均不含任何密钥）。

## 6. 门禁

在干净检出（`git clone` 到 `~/xray-go-work/clean`）上跑，日志 `evidence/business/terminal-round2-20261203/gates/go-gates.log`：

- `gofmt -l ./cmd ./internal` 干净
- `CGO_ENABLED=0 go build -mod=vendor -trimpath`：两个二进制成功，`idleleo` = `3c6e0226…`
- `go vet -mod=vendor ./...` 通过
- `go test -mod=vendor ./...` 全通过（含 `internal/cli`、`internal/schedule`、`internal/xraycfg`、`internal/legacybridge`）

**注意一处修复过程中的教训**：先前用于 A–F 阶段的二进制 `713b8c53…` 是从工作树目录构建的，`go version -m` 里只有 `vcs=git`、没有 `vcs.revision`/`vcs.modified`，无法追溯到提交。发现后把 A–H 全部重跑到 `3c6e0226…`（`vcs.revision=3e45358f…`、`vcs.modified=false`），本报告所有数字均来自重跑结果。

## 7. 剩余缺口

| # | 缺口 | 状态 | 说明 |
|---|---|---|---|
| G-1 | 证书状态页把 CLI 原始输出打在菜单框下，页脚重复一次 | OPEN | `cert-status-80x24.png`；需走 `menuPage` 渲染，属 Go 改动，冻结后未动 |
| G-2 | 120 列宽屏不做分栏，右侧大面积留白 | OPEN | 与上一轮同一项，未改 |
| G-3 | 波斯语在无 bidi 终端只显示逻辑顺序 | BLOCKED（终端能力） | 已附标注过的 RTL 参考图，不声称解决 |
| G-4 | 83 条 CLI 子命令英文叙述句未本地化（菜单回显时可见） | OPEN | 已归类，需单独一轮翻译 |
| G-5 | Actions 增量翻译链路 | BLOCKED | 缺 `AI_API_KEY` / `LIBRETRANSLATE_URL` |
| G-6 | 独立只读 QA 与负责人视觉签收 | OPEN | 本轮只有开发侧只读复核 |
| G-7 | `AGENTS.md` 缺失 | OPEN | 流程缺口，非产品缺陷 |

## 8. 冻结点与复现

```bash
# 1. 取冻结候选
git clone -b work/go-hardening-parity-20261119 https://github.com/hello-yunshu/Xray_bash_onekey.git
cd Xray_bash_onekey && git checkout 3e45358f4
# 2. 重建（必须干净检出，否则 vcs 戳不同、哈希不同）
docker run --rm -e HOME=/tmp -v "$PWD:/src" -v "$PWD/out:/out" -w /src golang:1.27.4 \
  sh -c 'CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo ./cmd/idleleo &&
         CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo-recover ./cmd/idleleo-recover'
sha256sum out/idleleo            # 期望 3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7
sha256sum out/idleleo-recover    # 期望 f3f2480ace8e936f6c7a8f378a50e469efdbf89c55152e5177df066995843449
```

## 9. 最短远端复验命令

前置：`192.168.3.223` 上已存在 `~/xray-go-work/{repo,build,venv,round2}` 与镜像 `idleleo-e2e:24.04`、Pebble 镜像缓存。把 `round2/` 换成仓库内 `evidence/business/terminal-round2-20261203/` 的脚本副本即可。

```bash
# 0. 候选必须是冻结哈希
sha256sum ~/xray-go-work/build/idleleo     # 3c6e0226…

# 1. 接管 + 回退阶梯（约 4 分钟，最重的一条：真实改 /usr/bin/idleleo）
bash ~/xray-go-work/round2/run_phase_a.sh

# 2. 加用户 / 传输域名 / 端口（约 6 分钟，含三次零写入负向）
bash ~/xray-go-work/round2/run_phase_bcd.sh

# 3. GeoData + 组件更新（约 6 分钟，含投毒与降级拒绝）
bash ~/xray-go-work/round2/run_phase_ef.sh

# 4. 真实 ACME 续期（约 4 分钟，起 Pebble + 独立网络）
bash ~/xray-go-work/round2/run_phase_g.sh

# 5. 18 屏视觉矩阵（约 7 分钟，37 次采集 + 背景像素校验）
bash ~/xray-go-work/round2/run_phase_h.sh

# 6. i18n 归类（秒级）
cd ~/xray-go-work/repo && python3 ~/xray-go-work/round2/gap_classify.py \
  --log ~/xray-go-work/evidence/round2/i18n/check-user-messages.log \
  --catalog internal/i18n/catalog.json --out /tmp/i18n
```

每个阶段结束看两处：`evidence/round2/phase-*/summary.json` 的 `fail` 必须为 0；`*run.log` 里 `PASS=n FAIL=0`。

## 10. 高风险集（复验时必须人工盯住）

| 风险 | 为什么危险 | 本轮证据 |
|---|---|---|
| 阶段 A 会改写宿主机 `/usr/bin/idleleo` 与 `/etc/idleleo` | 在容器里等价于"把节点入口换掉"，容器外执行会直接换掉真实入口 | 只在 `--privileged` 一次性容器内执行；回滚后脚本 sha256 与原文件一致 |
| `bridge activate` / `deactivate` 改动 systemd 与入口 | 失败会留下半激活状态 | 阶梯跑通后回到 `COMMITTED`，再由 `deactivate --export` 回滚 |
| 端口变更会重启 Xray（会话中断） | 生产上等于断连 | 断言旧端口关闭 + 新端口客户端出网 |
| 证书续期会重启 Xray 并替换证书 | 证书错配会导致全部客户端 TLS 失败 | 续期后用新证书做真实 TLS 握手校验，且失败路径保留旧证书 |
| 组件更新会替换 `/usr/local/bin/xray` | 装错版本整机不可用 | 摘要校验 + 备份 + 健康检查 + 坏摘要/降级拒绝 |
| `schedule install` 会写 systemd timer | 影响宿主调度 | 仅在容器内 `--container` |
| 阶段 H 会 `systemctl stop xray` 与卸载 | 会造成"节点掉线" | 只在容器内，且随后立即恢复并断言 active |

## 11. 推送与 CI

推送（快进，无 force push）：

| 提交 | 内容 |
|---|---|
| `c2c7146f4 → b76bc3dd8` | 迁移阶梯可执行（D1） |
| `3dffc0db1` | 端口/传输编辑保留用户（D2） |
| `3e45358f4` | GeoData 目录取证（D3） |
| `11a6dbb59` | 第二轮全部证据 + 报告 + 台账 + 覆盖表 + 视觉复核 + 证据索引 |
| `d9ba304a0` | 证据脱敏（主机路径、凭据） |
| `df10677a8` | ANSI 扫描把 PTY 捕获与抓取工具归类为证据 |

`df10677a8` 上 7 条工作流全绿：

| 工作流 | 结果 |
|---|---|
| Privacy Guard | ✅ success |
| Go parity stage gate | ✅ success |
| Go preview qualification (NOT FOR RELEASE) | ✅ success |
| Go real-root change acceptance (container) | ✅ success |
| Go CLI catalog | ✅ success |
| Go production parity release qualification | ✅ success |
| Test Install（含 security-regression） | ✅ success |

第一次推送（`11a6dbb59`）是红的，两个失败都值得记下来，因为它们暴露的是流程问题而不是"环境抖动"：

1. **Privacy Guard / Go parity stage gate：绝对家目录路径**。242 处命中，全部是我写的启动脚本与它们自己的日志。改成 `$HOME` 并在证据索引器里把主机家目录统一脱敏成 `/home/<user>`，复扫 0 命中。
2. **Test Install / security-regression：ANSI 扫描**。`test_color_output.py` 用**硬编码的目录清单**判断哪些文件是 PTY 证据；每新增一轮证据目录都要改这个清单，漏改就把 `.pty.log` 当成"生产输出里带转义序列"。当时 141321 处命中，其中还包括两个**更早**的证据目录（`terminal-final-20261201/pty-closeout02/`、`terminal-final-20261202-confirmation-simple/pty-closeout02-rerun/`），也就是说这条检查在本轮之前就已经是红的。

   修法不是放宽规则，而是把判据从"目录白名单"换成"审计证据树下的抓取文件后缀"（`.pty.log`/`.screen.log`/`.race.log`，并排除 `invalidated-attempts/`），外加按文件名把抓取/渲染工具归为夹具（它们本来就要引用 ESC 字节）。改完 `production-risk=0`、`terminal-evidence=235297`，脚本、Go 源码、生成的配置与文档仍然受原规则约束。

最终 HEAD `704f33e66`（仅文档改动）上同样跑了全部 7 条工作流：6 条首跑即绿，`Test Install` 首跑在 `security-regression` 第一步 `test_install_top_level_refusal.sh` 上**无任何输出直接退出 1**，同一 SHA 用 `gh run rerun --failed` 重跑后该作业与 `release-gate` 均转绿（run `47152894860`）。前一个 SHA `df10677a8` 的同一作业首跑即绿，两个提交之间只有报告文字差异，因此判定为 runner 抖动，不是代码或证据问题；这一点如实记录，不用重跑掩盖首跑失败。
