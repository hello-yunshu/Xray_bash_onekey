# 18 屏真实回归矩阵（第三阶段）

候选 `47032bdc5` / `idleleo` `ccf4154c…`，跑在一次性容器 `idleleo-r3-visual-20261204`（`idleleo-r3-base:20261204`，privileged，`IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY`）。所有帧由 `harness/r3_capture.py` 驱动真实 `/opt/candidate/idleleo` 菜单产生，`harness/build_frames.py` 用 pyte + Menlo/STHeiti 还原，未经手工编辑。

「探针结果」= 产品自身在结果页给出的验证状态（`✓` 已通过 / `!` 未验证 / 无），**不是**外部推断。

| # | 契约 ID | 帧（screens/） | 入口 | 输入路径 | 真实状态 | 探针结果 | 判定 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `home-healthy` | `home-zh-80x24.png` | 直接启动 `--lang zh` | 无 | 已安装，Xray `active`，Nginx 不适用，Reality+raw，对外 443，2 用户，证书不适用 | 无 | PASS |
| 2 | `home-narrow` | `home-zh-40x24.png` | 启动，`TIOCSWINSZ` 40×24 | 无 | 同 1，单列折叠 | 无 | PASS |
| 3 | `home-new` | `home-new-zh-80x24.png` | 启动加 `--root /tmp/r3-fresh-root` | 无 | 空 root，未安装 | 无 | PASS |
| 4 | `home-legacy` | — | — | — | 容器内无法构造旧版安装标记 | — | OPEN（复用第二轮帧） |
| 5 | `home-fault` | `home-fault-zh-80x24.png` | 启动（`systemctl stop xray` 之后） | 无 | Xray 停用，故障态 | 无 | PASS |
| 6 | `home-relay` | — | — | — | 需真实中转节点 | — | OPEN |
| 7 | `users` | `users-en-80x24.png` | `2` | 无 | 2 个用户，VLESS-Reality-in | 无 | PASS |
| 8 | `add-user` | `add-user-input-en-80x24.png`、`add-user-confirm-en-80x24.png`、`add-user-result-en-80x24.png` | `2` → `2` | 输入 `r3probe` → `1` 确认 | 新用户写入成功 | `✓ Configuration committed` + `! Client connection was not verified` | PASS |
| 9 | `remove-preview` | `remove-select-en-80x24.png`、`remove-preview-en-80x24.png`、`remove-cancel-en-80x24.png` | `2` → `3` | 选 `1` → `0`（默认取消） | 未删除，零写入 | 无 | PASS |
| 10 | `port-preview` | `port-preview-en-80x24.png`、`port-preview-links-en-80x40.png` | `1` → `4` | 输入 `8443`；再按 `S`，输入 `203.0.113.10` | 直连拓扑，旧 443 / 新 8443；链接页整屏列出 3 个用户的旧/新 `vless://`（已脱敏） | 无（预览不写盘） | PASS |
| 11 | `result-ok` | `result-apply-en-80x24.png` | `1` → `4` → `8443` → `1` | 同上后确认 | 端口已改，服务在跑，新端口客户端请求成功 | `✓` ×4（提交/校验/服务/客户端） | PASS |
| 12 | `result-error` | `result-error-en-80x24.png`、`result-error-details-en-80x24.png` | `1` → `4` | 输入 `9443`（保留端口） | 内核拒绝，配置未改 | 失败原因 + `2` 展开详情 | PASS |
| 13 | `result-partial` | — | — | — | 「已提交但客户端未验证」在容器内不可稳定构造 | — | OPEN（单测覆盖） |
| 14 | `result-cancel` | `result-cancel-en-80x24.png` | `1` → `4` → `8443` → `0` | 同上后取消 | 零写入（sha 相同） | 无 | PASS |
| 15 | `maintenance` | `maintenance-zh-80x24.png`、`updates-menu-zh-80x24.png` | `6` → `1` | 无 | 维护与更新、子菜单 | 无 | PASS |
| 16 | `language` | `language-zh-80x24.png`、`language-cancel-zh-80x24.png` | `L` | `0` 取消 | 六语列表 | 无 | PASS |
| 17 | `home-en` | `home-en-80x24.png` | 启动 `--lang en` | 无 | 同 1，英文 | 无 | PASS |
| 18 | `home-ascii` | `home-ascii-40x24.png` | 启动 `IDLELEO_ASCII=1 NO_COLOR=1 TERM=dumb`，40×24 | 无 | ASCII 降级，边框 `-`、状态 `[OK]`、提示符 `>` | 无 | PASS |

## 契约外补充帧（同一候选，同一批次）

| 帧 | 用途 |
| --- | --- |
| `home-fr-80x24` / `home-fa-80x24` / `home-ru-80x24` / `home-ko-80x24` | 六语完整性（fa 为 RTL 语言，只验证单语帧不溢出） |
| `home-zh-120x40` | 大屏最大宽度约束 |
| `port-preview-links-en-80x40` | 链接块整屏可见（24 行装不下，见参考图对照问题 7） |
| `home-nocolor-en-80x24` | 无色模式可读性 |
| `nodes-en-80x24` / `nodes-after-apply-en-80x24` | 端口变更前后节点页对照 |
| `cert-menu-zh-80x24` / `cert-status-zh-80x24` / `cert-renew-confirm-zh-80x24` / `cert-renew-cancel-zh-80x24` | 证书页框、续期确认、取消 |
| `result-error-details-en-80x24` | 失败详情展开 |
| `remove-*` / `add-user-*` | 用户线三态分离 |

## 过程帧（无独立契约屏，但保留为证据）

`redacted/` 内 47 条转录包含 11 条过程帧：`nodes-before-apply`、`nodes-error`、`nodes-before-*`、`users-after-add`、`users-return`、`cert-menu-return`、`cert-menu-return2`、`cert-menu-renew`、`maintenance-return`、`home-return`、`nodes-after-cancel`。它们证明「返回后状态正确」，不单独计入 18 屏。
