# 第二十三轮交付与 CI 对账（2026-12-09）

## 结论

本轮 Round22 产品候选已提交并推送到授权开发分支，最新开发 HEAD 的 7 个 workflow 全部成功。产品候选二进制 SHA-256 仍为 `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665`。完整 Xray Go 重构 Goal **仍为 NO_GO / OPEN**：证书续期 writer handoff、定时组件更新 handoff、NGINX 正向更新证明及最新候选的完整 18 屏矩阵尚未关闭。

## 提交与构建对象

| 对象 | 值 |
|---|---|
| 分支 | `work/go-hardening-parity-20261119` |
| 产品代码提交 | `f6194f21c150570fd2022329ed50fed4d3b277f9` |
| 最终代码/探针验证 HEAD | `7aae962528215f4246ede0535489d7420345467a` |
| 当前报告分支 HEAD | `9436f83cfe4b34e47edfcb2c5f913e3ff5415152` |
| `idleleo` SHA-256 | `ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665` |
| `idleleo-recover` SHA-256 | `ede3fc6cac233ea0c5ed2db8b41d865e5e6a526a2fcd60e4f0b0a15d9f690a44` |

Round22 候选在 Ubuntu `.223` 的 Go 1.27.4 Docker 构建环境中生成。最终实际运行证据、61/0 汇总、真实 HTTP-01 和服务部分重载失败后的证书回滚见[Round22 证据包](evidence/business/schedule-cert-reload-rollback-round22-20261209/README.md)。候选源码修复位于产品代码提交 `f6194f2`；其后的提交只处理证据路径脱敏和 CI 探针/分类，不改产品二进制。

## 最新 HEAD 的 CI

代码/探针 HEAD `7aae962` 与后续报告分支 HEAD `9436f83` 上的七个 workflow 全部成功：

- [Privacy Guard](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/48135431065)
- [Go parity stage gate](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/48135430771)
- [Go preview qualification](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/48135430661)
- [Go CLI catalog](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/48135431014)
- [Go real-root change acceptance](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/48135430635)
- [Go production parity release qualification](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/48135430659)
- [Test Install](https://github.com/hello-yunshu/Xray_bash_onekey/actions/runs/48135431058)

本地实际执行的 ANSI 输出防回归检查为 **87 passed / 0 failed**。production parity qualification 的 28 个真实功能夹具通过；F15 的 real-Xray StatsService 探针修正了未固定语言时只接受英文文案的问题。该修正没有改变退出码、业务行为或语言契约。

## 失败记录与修复

失败运行保留在 GitHub Actions，没有改写历史结果：

1. `f6194f2` 首次 Privacy Guard 和 Parity stage gate 因新入库日志、摘要文件及 runner 脚本含 runner 的实际 home-directory 用户路径而失败。将路径改为 `<HOST_HOME>` 并在证据 README 说明纯路径脱敏后，重算 Round22 `SHA256SUMS` 和索引；`1f27115` 上 Privacy Guard 与 stage gate 成功。
2. `1f27115` 上 production parity 的 F15 有三条文案断言错误地假设默认英语，产品按契约默认中文输出；同次 Test Install 的 ANSI 检查把解析 PTY 的 `capture_port_preview_expanded.py` 误判成产品输出。F15 现在接受该探针覆盖的英文/中文对应诊断；ANSI 分类器只对该确实读取并解析捕获字节的证据工具增加精确文件名分类，并新增分类断言。
3. `7aae962` 与报告 HEAD `9436f83` 上全部七个 workflow 成功，包含 production parity 与 Test Install。此前失败证据保留，未放宽业务验收条件。

## 字体与界面证据

产品使用终端自身字体，不捆绑或要求安装 CJK/其他语言专用字体。Round22 实际渲染记录中的系统 `monospace` 为 Ubuntu fontconfig 默认返回值；运行没有安装字体包。中文和语言名称由系统字体匹配/字形 fallback 显示。截图及 PTY 还原是实际捕获画面，不是设计样例；字体与视觉复核见[默认字体视觉复核证据](evidence/pty/candidate-33be8a0-20261208-matrix/actual-matrix/visual-followup-20261209/README.md)。

用户已对先前实际界面回复“接受当前界面”。但最终候选仍没有重跑完整的 18 屏独立视觉矩阵；Round21 的审查结论为 17 PASS / 1 PARTIAL（原生双向文本终端布局），所以完整候选视觉验收仍标为 OPEN。

## 未完成项

| 项目 | 状态 | 还需完成 |
|---|---|---|
| D2-14 Bash→Go 证书 writer handoff | PARTIAL | 从 Bash 安装配置安全迁移域名及有效 ACME directory，建立唯一写入方事务，按快照/回滚处理 `ssl_update.sh` cron，并在同一 Bash-owned root 上验证成功续期、CA 失败保留和客户端不中断。此前真实测试刻意保留了 Bash cron。 |
| D2-07 定时 Xray/Nginx 更新 | BLOCKED / OPEN | Go scheduler 尚未接管已签名组件更新、Bash 每日节奏/重试语义及显式授权的可回滚 cron handoff。 |
| D2-13 上游正向更新 | PARTIAL | 审计时没有更高 Xray 官方版本；尚无 NGINX 新稳定版生产信任链下的正向更新运行证据。 |
| 最终候选 18 屏独立矩阵 | OPEN | 最新候选上逐屏捕获并由独立 QA 对 18 个 contract ID 做视觉审查；完整物理 RTL bidi 终端证据仍受环境限制。 |
| 外部平台/终端 | BLOCKED / OPEN | Actions 在线翻译凭据、原生 bidi、Windows/PuTTY、手机 SSH 环境不可用，继续按阻断项记录。 |

没有合并主线、打 tag、正式发布或操作生产 VPS。
