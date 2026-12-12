# 第四阶段证据树（2026-12-05）

候选：`idleleo` `3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a`，
产品提交 `516489b634139546d3db4ceec60de4e48c2478e6`。所有产物都来自这一个二进制：
一次性容器里挂载只读候选，真实 PTY 驱动，真实业务事务。

## 目录

| 目录 | 内容 | 怎么再生 |
| --- | --- | --- |
| `harness/` | 驱动、渲染器、索引器 | — |
| `redacted/` | 77 条 PTY 转录（已脱敏，覆盖 18 屏与全部快捷键路径） | `python3 harness/r3_capture.py CONTAINER DIR <home\|home-states\|users\|cert\|maintenance\|language\|port-preview\|port-links\|port-error\|port-apply>` 与 `python3 harness/r4_shortcuts.py CONTAINER DIR <verify-users-keys\|verify-cert-detail-keys\|verify-result-keys\|verify-input-page-keys\|verify-zero-write>` |
| `screens/` | 77 张终端帧 PNG | `python3 harness/build_frames_r4.py --round4 redacted --round3-screens ../terminal-round3-20261204/screens --out .` |
| `before/` | 同一 harness 打在改前候选 `3acfc62`（`5d2f27ce…`）上的复现转录与帧 | `r4_shortcuts.py` 的 `repro-*` 场景；`probe-*` 为同容器手工驱动 |
| `before-after/` | 5 组关键页改前/改后并排 | 同上一条渲染命令 |
| `flows/` | 3 条真实交互链路（`?` → 返回 → `L` → 切换后继续） | 同上 |
| `business/` | 端口事务：取消零写入、443→8443、status、回退 443 | `bash harness/business_capture.sh CONTAINER DIR` |
| `cli-i18n/` | 六语言 CLI 文案检查（真实二进制，无 mock）；含一次作废的宿主尝试与说明 | `cli-i18n/README.md`（须在容器内以 uid 65534 跑，否则 `stats query requires root` 走不到） |
| `rtl/` | mlterm + Xvfb 的波斯语真实帧、英文对照、环境与失败记录 | 见 `rtl/NOTES.md` |

## 脱敏与校验

- 转录渲染时先过 7 条替换规则（UUID、`pbk=`、`sid=`、`shortId=`、`shortIds`、`shareUri`、
  `oldShareUri`）；`business/`、`cli-i18n/`、`rtl/` 的文本产物在出证据时过同一套规则。
  每次命中都记进 `frame-manifest.json` 的 `redactions` / `artefactRedactions`。
- `evidence-index-round4-20261205.json`：206 个文件的 SHA-256、按后缀统计，以及一次
  6 类凭据形状的复扫；**108 个文本文件、0 命中**。
- `SHA256SUMS`：`sha256sum -c` 可直接核对。

## 口径

- `design-reference-layered/` 参考渲染只作对照，不是运行证据。
- 帧里的按键回显（例如提示行后面的 `?`、`L`、`0`）是真实输入，不是后期合成。
- 业务断言以监听、服务态、配置 SHA-256、Reality 握手结果为准；颜色与字符串计数只作辅助。
