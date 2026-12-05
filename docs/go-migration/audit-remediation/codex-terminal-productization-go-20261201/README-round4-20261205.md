# 第四阶段交付入口 · 2026-12-05

> 2026-12-06 增量复验已补齐当前候选的 `result-partial` 运行证据，并纠正该页快捷键的覆盖范围。见[独立复验](final-round4-reverify-20261206.md)。

本阶段接着第三阶段的收尾继续做，处理第三阶段账本里仍然留着四类未闭合项：详情页快捷键、
剩余英文 CLI 文案、在线增量翻译、RTL/Windows/移动端终端覆盖；另外补 CI 与冻结交付。
第三阶段的文档、账本与证据全部保留，未删除也未覆盖。

## 先看什么

| 想知道 | 打开 |
| --- | --- |
| 这一轮做了什么、哪些还没闭合 | [report-round4-20261205.md](report-round4-20261205.md) |
| 逐条判定（PASS / FAIL / OPEN / BLOCKED / 复用） | [acceptance-ledger-round4-20261205.md](acceptance-ledger-round4-20261205.md) |
| 候选二进制的哈希、构建参数、CI | [candidate-round4-20261205.json](candidate-round4-20261205.json) |
| 怎么从零独立复验 | [reverify-round4-20261205.md](reverify-round4-20261205.md) |
| 第三阶段的复验报告（历史，保留） | [final-reverify-20261205.md](final-reverify-20261205.md) |
| 第三阶段账本（历史矩阵，保留） | [acceptance-ledger-round3-20261204.md](acceptance-ledger-round3-20261204.md) |
| 证据树本体 | [evidence/business/terminal-round4-20261205/](evidence/business/terminal-round4-20261205/) |

## 候选

- 产品提交：`516489b634139546d3db4ceec60de4e48c2478e6`（分支 `work/go-hardening-parity-20261119`）
- 产品提交链：`69f997ca4` → `09629fed5` → `d67c4a30a`（被下一条取代）→ `516489b63`（当前候选）
- 证据/文档提交：`5e23f6392`（与产品提交分离）
- `idleleo` = `3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a`（18,106,932 字节）
- `idleleo-recover` = `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`（8,535,910 字节）
- 两次独立干净导出（`git archive` → `~/r4-freezeC`、`~/r4-freezeD`）同哈希

## 证据树

```
evidence/business/terminal-round4-20261205/
├── harness/          复跑用的驱动与渲染器（r3_capture.py、r4_shortcuts.py、build_frames_r4.py、
│                     build_frames.py、cli_i18n_check.sh、business_capture.sh、index_round4.py、verify_index.py）
├── redacted/         本轮真实 PTY 转录（已脱敏，与 screens/ 一一对应）
├── screens/          真实终端帧 PNG（同一格模型：pyte + Menlo/STHeiti/Arial Unicode）
├── before/           同一 harness 打在本轮改前候选（3acfc62 / idleleo 5d2f27ce）上的复现转录与帧
├── before-after/     关键页改前/改后并排图
├── flows/            组页快捷键真实交互链路（? → 返回 → L → 切换后继续）
├── business/         端口事务业务证据（取消零写入、443→8443、status、回退 443）
├── cli-i18n/         六语言 CLI 文案检查（真实二进制）
├── rtl/              mlterm + Xvfb 下的波斯语真实终端帧与英文对照
├── frame-manifest.json
├── evidence-index-round4-20261205.json
└── SHA256SUMS
```

## 口径

参考渲染（`design-reference-layered/`）只作对照，不是运行证据；`screens.json` 自标
`design-reference-not-runtime-evidence`。本阶段所有判定只认本轮候选二进制产生的产物，
复用历史证据的每一项都写明新代码边界与复用理由（见账本 H 段）。视觉最终签收仍归负责人，
本阶段不自我签收。
