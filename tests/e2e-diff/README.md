# bash vs Go 差分套件（tests/e2e-diff）

用同一批容器场景分别驱动 **bash 版 `install.sh`** 与 **Go 版 `idleleo`**，逐层比对安装、菜单操作、子脚本与升级链的差异。

本目录**独立于** `tests/go-parity/a2`：a2 已被 `go-parity-stage.yml` 门禁引用，本套件只读引用其镜像与驱动，不修改 a2 任何文件。

## 状态

| 阶段 | 状态 | 说明 |
|---|---|---|
| P0 基线冻结 | 已完成 | 场景矩阵、提示词表、ED 骨架、本 README、证据目录 |
| P1 环境与驱动冒烟 | 已完成 | 2026-11-13；M1/M4 × bash/go 全部 install rc=0 且 L4 PASS（run-id `20261113-2342-2078a45`） |

## 目录

```
tests/e2e-diff/
  README.md                 # 本文件
  matrix.json               # P0 冻结：M1–M10 安装矩阵 / OPS-01–30 / S1–S9 / 升级链
  expected_diffs.json       # P0 冻结：EXPECTED-DIFF 登记表（当前 5 条 pending）
  drivers/prompts.tsv       # P0 冻结：bash 交互提示词 → 应答映射
  run_p1_smoke.sh           # P1：M1/M4 × bash/go 冒烟编排（含 DNS 钉扎与 L4）
  image/Dockerfile          # P1：Ubuntu 24.04 底座 + 驱动/采集依赖
  drivers/bash_menu.exp     # P1：bash 交互驱动（reality/tls/relay）
  drivers/bash_install.sh   # P1：容器内跑 bash 安装 + 采集
  drivers/go_install.sh     # P1：容器内跑 idleleo 安装 + 采集
  drivers/go_cli.py         # P1：Go CLI 驱动与 --help 能力核对
  collect/                  # P1：manifest/runtime/normalize/identity/sanitize/l4 + self_check
  evidence/<run-id>/        # 每次运行的证据（文本/JSON 可提交，大文件放 /tmp 只记 sha256）
  mirror/ compare/ cases/   # 后续阶段逐步新增
```

## run-id 规则

`YYYYMMDD-HHMM-<git 短 sha>`，取开始运行时的本地时间（Asia/Shanghai）与 `git rev-parse --short HEAD`。

P0 的 run-id 为 `20261113-1721-fee7a68`。

## 冻结内容（P0）

`matrix.json`：

- `install`：M1–M10，覆盖 Reality 标准/前置 Nginx/附加传输、TLS ws/gRPC/xHTTP/组合、ACME、无 TLS、中转节点。
- `ops`：OPS-01–OPS-30，覆盖主菜单 2/3/4/5/6/7/8/9 的可交互操作；每条带 `verdict`（`must-match` / `go-missing` / `allowed-diff`）。
- `subscripts`：S1–S9，被主流程调用的外部子脚本（fail2ban、traffic_blocker、file_manager、auto_update、ssl_update、geo_update、acme.sh、tcp.sh、superspeed.sh）。
- `upgrade`：官方路径 R1（`idleleo xray install --keep-config`），R2 bridge 只在 M1/M4 抽测；断言 U1–U8；失败注入 I1–I4。
- `layers`：L0 退出码 / L1 产物清单 / L2 配置语义 / L3 运行时状态 / L4 连通性 / L5 日志 / L6 幂等。

`drivers/prompts.tsv`：

- 列：`flow / seq / context / prompt_regex / answer / confidence / source`。
- `verified` 89 行（来自 a2 已跑通的 expect 转录、install.sh 菜单行号与 OPS-09/OPS-31 实跑转录），`inferred` 52 行（由 install.sh 字符串推导）。
- **所有 `inferred` 行必须在 P1 首次真实运行时确认**；未确认前不得据此判定业务差异。任何提示未匹配都记 `HARNESS-ERROR`，禁止盲发回车。

`expected_diffs.json`：

- 分类以外仅剩 1 条登记：ED-005 Rill AI（OPS-29，`approved`）；ED-001/ED-002/ED-003/ED-004 已随实现落地删除（ED-003 随 C2 流量阻断落地）。
- 每条必须有 `owner` + `approved_by` + `expires`；当前全部为空、`status: pending`。
- `pending` / 过期 / 未知 / 通配（`*`）一律按 `DIFF-BLOCKER`，不是豁免。

## P1 环境与驱动冒烟（2026-11-13）

运行：

```bash
bash tests/e2e-diff/run_p1_smoke.sh
# HARNESS-ERROR 后单侧重跑（复用同一 run-id 证据目录）：
E2E_RUN_ID=<run-id> E2E_ONLY=M4/go bash tests/e2e-diff/run_p1_smoke.sh
```

- 镜像 `idleleo-e2e:24.04`，底座与 a2 同一 digest；image id 记入 `run.json`。
- `idleleo` 用 `golang:1.27.4` 编译（`-buildvcs=false -trimpath`、`CGO_ENABLED=0`、`GOFLAGS=-mod=vendor GOPROXY=off`）；xray 优先取 a2 缓存（26.10.31），两侧安装期不再换版本。
- bash 侧 `drivers/bash_menu.exp` 严格按提示词应答；未匹配/EOF/超时/意外主菜单 → `HARNESS-ERROR` 且不计通过。Go 侧 `drivers/go_install.sh` 调 `idleleo xray install`。
- 采集 `collect/{manifest,runtime,normalize,identity,sanitize,l4}`；`collect/self_check.sh` 为离线自检。
- 服务端与客户端分属不同 netns、同一 docker network；L4 经代理请求 `http://example.com/` 并校验正文。安装配置的 freedom 出站会黑洞私网/回环目标，因此不能用容器内 loopback origin。
- M4 的 Go 参数 `--port 9000 --public-port 443`：前者是 nginx 背后的回环 inbound 端口，后者是 nginx 监听端口；都用 443 会让 xray 与 nginx 争抢 `:443`。
- 主机 DNS 偶发把 `github.com` 解析到黑洞地址、Docker 内置 DNS 偶发 SERVFAIL。runner 启动时用 macOS 解析器解析 GitHub/CDN 域名并写入 `--add-host`（`E2E_GITHUB_IP` 可覆盖 `github.com`）。这只修测试环境的域名解析，不改变任何一侧的下载逻辑。
- 结果：`evidence/20261113-2342-2078a45/p1/smoke.md`，M1/M4 × bash/go 均 install rc=0、L1/L3 产物齐全、L4 PASS、`normalize.py` 两次输出一致、无 `NORMALIZE-UNSTABLE`。

P1 未覆盖（留给后续阶段）：M2/M3/M5–M10、relay 分支、ACME、OPS 菜单操作、外部子脚本、R1/R2 升级链。

## P2 配置编辑场景（E1–E6，Go）

编辑场景跑在真实安装之上：先按 matrix 的 `base` 安装，再在容器内执行编辑，最后重跑 L4
（`edit_job`，驱动 `drivers/go_edit.sh`；E5/E6 用 `drivers/go_edit_tls.sh`）。

```bash
E2E_ONLY=E5,E6 bash tests/e2e-diff/run_p2_matrix.sh
```

For isolated OPS-08 or OPS-30 reruns where container egress cannot discover the host's
public IP, `E2E_TEST_PUBLIC_IP` may supply an RFC 5737 TEST-NET IPv4 address.
This is accepted only with `E2E_ONLY=OPS-08` or `E2E_ONLY=OPS-30`; it answers
the real Bash wizard's manual-IP prompt and leaves the real Bash/Go installs
intact. The OPS-08 harness also provides an in-network TLS 1.3 decoy for
Reality's fallback path so the known-SNI handshake does not depend on public
egress. These fixtures do not establish public reachability. Example:

```bash
E2E_RUN_ID=ops08-offline-<short-sha> E2E_ONLY=OPS-08 \
  E2E_TEST_PUBLIC_IP=203.0.113.10 bash tests/e2e-diff/run_p2_matrix.sh
```

- E5：TLS 证书替换成功路径（M4）。校验写入、reload、本地握手、jobs.json 续期目标、
  旧证书对进入 `edit-<ts>/`、runtime 逐字节不变且 Xray 不重启。
- E6：回滚路径（M4）。(a) `--domain` 与证书 SAN 不匹配时写前拒写、零落盘；
  (b) 用 systemd drop-in `ExecReload=` + `ExecReload=/bin/true` 让 reload 静默不生效，
  探针发现证书不符后整体回滚（runtime/nginx fragment/jobs.json/证书），服务保持 active。
  注意：`ExecReload` 是多值指令，必须先写空赋值重置，否则 systemd 会同时执行原命令。
- 限制：E6b 的失败点由「reload 静默未生效」制造，验证的是写入后探针兜底与全量回滚，
  不是 Nginx 证书加载失败分支。探针对「证书不符」有 5s 重试窗口（reload 异步）。
- 证据：`evidence/e5e6-11150953-3f25259/p2/E5|E6/go/edit/`（checks.json、edit.json、
  edit.err、state-*/、backup/、L4-before|after/）。

## 已知未决项（P0 如实记录，P1 后更新）

| 项 | 状态 | 处理 |
|---|---|---|
| M8（ACME） | `eligible: false` | Pebble 在本容器网络的 HTTP-01/TLS-ALPN 解析方案未定，结果记 `HARNESS-BLOCKED`，不判过 |
| Go 侧 argv | M1/M4 已 `verified: true`；其余仍 `false` | 进入 P2 前逐条用 `idleleo ... --help` 核实 |
| M2（Reality + Nginx） | 待核实 | Go 是否有等价前置能力未知；若无，记 capability gap，不伪造通过 |
| prompts `inferred` | M1/M4 实跑已确认；其余未确认 | 未确认不得用于判定，首次真实运行后回填 |
| ED 条目 | 5 条全部 pending | 未批准即 BLOCKER；P7 前必须清零或补齐审批 |
| M4 Nginx 目录 | bash `/usr/local/nginx`；Go `/etc/idleleo/conf/nginx` | L1 结构差异，P2 按证据登记，P1 不判过 |
| ws path / shortId | bash 随机生成 | L2 需归一化或登记为差异，客户端配置读实际值 |

## 证据

每次运行写入 `evidence/<run-id>/<阶段>/`。P0 证据在 `evidence/20261113-1721-fee7a68/p0/`：

- `run.json`：run-id、commit、冻结时间、产物 sha256、自检结果、未决项。
- `self-test.log`：`compare_real_runtime.py --self-test` 输出。
- `a2/`：a2 reality/raw 冒烟转录（存在即为跑过；缺失表示未执行）。

## 复跑 P0 自检

```bash
python3 tests/go-parity/a2/compare_real_runtime.py --self-test
A2_EVIDENCE="$PWD/tests/e2e-diff/evidence/<run-id>/p0/a2" \
  bash tests/go-parity/a2/run_bash_real_install_container.sh reality raw
```

## 判定门槛（后续阶段）

- `must-match` 项出现未登记的差异 → `DIFF-BLOCKER`。
- `EXPECTED-DIFF` 只按 `(id, scenario, layer, path, field)` 精确抑制，报告必须引用 ED 号。
- `go-missing` 表示 Go 无该能力，记录为 capability gap，不按差异豁免。
- 任何 `HARNESS-ERROR` 必须在进入下一阶段前归因清除。
