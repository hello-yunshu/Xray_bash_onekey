# 第三阶段交付入口（Idleleo / Xray Go 终端产品化）

本页是第三阶段的**唯一入口**。九份产物按「先看结论 → 再逐条核 → 再自己复算」的顺序排列，每条都能点开对应文件。

- 分支：`work/go-hardening-parity-20261119`
- 产品提交：`3acfc620692a8e38d0c4458a0e1fee1d27fd357f`
- `idleleo` = `5d2f27ce573d05e8acc8274cdda44ab6c9a6333b50d0d234cf96db992e091c9a`（18,064,426 字节）
- `idleleo-recover` = `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`（8,535,910 字节）
- 构建：`go1.27.4 linux/amd64`，`golang:1.27.4@sha256:6c84d962…`，`CGO_ENABLED=0 GOARCH=amd64 go build -mod=vendor -trimpath -buildvcs=false`
- 证据索引：110 个文件、1,481,651 字节，**脱敏复扫 0 命中**

## 一、先看这三份

| 产物 | 内容 | 适合谁 |
| --- | --- | --- |
| [report-round3-20261204.md](report-round3-20261204.md) | 中文审计报告：接手基线、七条缺陷逐条、i18n、视觉与业务回归、冻结与交付、独立 QA、三项分开的结论 | 想知道发生了什么、结论是什么 |
| [acceptance-ledger-round3-20261204.md](acceptance-ledger-round3-20261204.md) | 逐条验收账本：A 接管 / B 缺陷 / C i18n / D 视觉 / E 业务 / F 复用 / G 冻结，每条 PASS·FAIL·OPEN·BLOCKED 或复用，附证据与候选 | 想逐项核对或挑刺 |
| [handoff-round3-20261204.md](handoff-round3-20261204.md) | 冻结与交接：提交序列、构建可复现性、证据归属、被取代的候选、CI | 想接手或复验 |

## 二、证据

| 产物 | 内容 |
| --- | --- |
| [evidence-index-round3-20261204.json](evidence-index-round3-20261204.json) | 逐文件 SHA-256 + 脱敏复扫结论 + 候选指纹 |
| [candidate-round3-20261204.json](candidate-round3-20261204.json) | 候选与构建事实（含四个被取代候选的完整哈希：`57acd0cdd` `b2fdff85…`、`47032bdc5` `ccf4154c…`、`41ef929c4` `6eaffcca…`、`4dfb018e6` `0539f315…`） |
| [screen-matrix-round3-20261204.md](screen-matrix-round3-20261204.md) | 18 屏矩阵：入口、输入路径、真实状态、产品探针结果、判定（15 PASS / 3 OPEN） |
| [reference-comparison-round3-20261204.md](reference-comparison-round3-20261204.md) | 5 张参考图 × 8 维度对照，14 条问题与处置 |
| `evidence/business/terminal-round3-20261204/screens/` | 36 张真实 PTY 帧（含六语、40/80/120 列、ASCII、NO_COLOR、80×40 链接页） |
| `evidence/business/terminal-round3-20261204/before-after/` | 6 张关键页改前/改后对照 |
| `evidence/business/terminal-round3-20261204/redacted/` | 47 条脱敏转录（唯一交付的原始日志形态） |
| `evidence/business/terminal-round3-20261204/business/` | 9 份业务证据：端口真改、回退探针、改后/回退后监听、状态、取消零写入 |
| `evidence/business/terminal-round3-20261204/harness/` | 采集、渲染、索引、校验、业务重跑五个脚本，可原样重跑 |

关键业务证据直接可读：

- `business/port-cancel-zero-write.txt` — 取消前后配置 sha 相同（`identical=yes`）
- `business/listeners-after-port-change.txt` — `*:8443 LISTEN` + `xray active`
- `business/apply-8443.json` / `business/revert-to-443.json` — `realityProbe: ok: vless+reality handshake+request through 127.0.0.1:<port>`
- `business/status-after-port-change.json` — `matchesMetadata: true`、`drift: []`、`sha256` 等于 `apply-8443.json` 的 `newSha256`
- `business/listeners-after-revert.txt` — 回退后 `*:443 LISTEN` + `xray active`，配置 sha 回到改动前

## 三、自己复算（在 `ubuntu@192.168.3.223` 上）

完整手册见 [reverify-round3-20261204.md](reverify-round3-20261204.md)。三条最短路径：

```bash
# 1. 哈希对不对
sha256sum ~/r3-freeze7/out/idleleo ~/r3-freeze7b/out/idleleo
#    期望都是 5d2f27ce573d05e8acc8274cdda44ab6c9a6333b50d0d234cf96db992e091c9a

# 2. 证据树有没有被动过
cd <REPO>/docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/business/terminal-round3-20261204
python3 harness/verify_index.py --root . --index ../../../evidence-index-round3-20261204.json
#    期望 RESULT: evidence tree matches its index

# 3. 有没有残留凭据
python3 harness/index_round3.py --root . --out /tmp/rescan.json \
  --meta ../../../candidate-round3-20261204.json
#    期望 rescanHits=0
```

重建二进制、重跑端口事务、重跑静态门禁的命令在同手册第 2、5、6 节。

## 四、结论与状态（分开写清楚）

1. **候选技术验收建议**：建议接受 `3acfc6206`。七条缺陷全部落到产品代码并由真实入口重跑；两次独立干净构建同哈希；证据树可复算、复扫 0 命中；端口事务在一次性容器内完成真改、真探测、真回退、真取消。
2. **独立 QA 结果**：已完成，只读复核 36 帧与 5 张参考图；指出 3 条落在修复范围且账本与帧不符的问题（取消页双操作栏、链接帧看不到链接、返回导航写错），**已全部改在产品代码里并整批重出证据**；其余 11 条记为观察（版面栅格、标题写法、静态提示符、留白等）。QA 不构成签收。
3. **业主签署状态**：**未签署**。视觉最终裁定、以及下列两项留白，都等业主决定：
   - 契约屏文本与真实页面措辞的差异（`screens.json` 自标 `design-reference-not-runtime-evidence`，这些措辞自 `a1e0838bd` 起未变）；
   - 34 条 CLI 英文文案是否翻译（菜单不可达，逐条理由在允许清单）。

## 五、明确未闭合的项

| 项 | 状态 | 原因 |
| --- | --- | --- |
| `result-partial` 屏 | OPEN | UI 不可触发；单测断言「提交成功不得宣称连通」 |
| `home-legacy` 屏 | OPEN | 容器内无法构造旧版安装标记 |
| `home-relay` 屏 | OPEN | 需真实中转节点 |
| 详情页 `?`/`L` 快捷键 | OPEN | 详情页只接受 `0`，加提示会是空承诺 |
| 增量翻译回填 | BLOCKED | 缺 `LIBRETRANSLATE_URL` / `LIBRETRANSLATE_API_KEY` |
| 阿拉伯连写与 RTL 重排 | OPEN | 无 bidi 终端；帧内有字形但不连写，转录字符完整 |
| Windows / 移动端终端 | OPEN | 无环境，未声称覆盖 |

## 六、红线自查

- 只推授权分支 `work/go-hardening-parity-20261119`，快进，不强推、不合并主线、不打标签、不发版。
- 未改验收标准、未批准行为差异、未自我签收。
- 入口替换、端口、证书、更新、服务重启全部发生在一次性容器 `idleleo-r3e` 内；宿主服务与生产 VPS 未触碰。
- 他人 42 条未跟踪证据全程未动；原始未脱敏转录只留在宿主机，未进仓库。
