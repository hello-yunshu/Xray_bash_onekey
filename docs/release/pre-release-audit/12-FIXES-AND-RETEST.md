# 12 — 本轮修复与复测记录

> 分支：`audit/pre-release-20261220`（基于 PR #201 head `f4a9e73d1`；未改 main、未合并 PR、未发 Release、未推 tag、未用生产签名私钥、未动生产服务器）。
> 代码/测试修复提交：`17453135c8331ce985564912f43a2d1f00a09e6b`（`17453135c`）；文档/证据在本地分支 `audit/pre-release-20261220` 的独立 docs(audit) 提交中（SHA 见最终汇报与 `git log`）。
> 最终候选二进制：`/tmp/idleleo-fix`，SHA256 `1760e37bf97e695be38afc24cec1c6eef9d32fbcbf42df2c44f56d5e74943171`（= `/tmp/idleleo-fix2`，由修复提交构建；哈希见 `evidence/final-hashes.txt`）。
> 修复前基线二进制 `/tmp/idleleo-pre`（PR #201 head `f4a9e73d1` 构建，SHA256 `51f05ac9598128f68a4df06ccba7f3f87f6c9f58a54cdcd84febb53e0c8e3610`）仅用于探针对照。

## 1. 修复清单（12 类；矩阵中 9 项完全关闭，10 项部分修复另记复测结果）

| # | 缺陷（修复前行为） | 修改文件 | 测试/验证 | 结果 |
|---|---|---|---|---|
| 1 | `--transport ws+xhttp` 被拒；Reality+额外传输不生成 ws+xhttp；edit/classify 不识别组合；重装 adopt 退化为 raw | `internal/xraycfg/xraycfg.go`, `edit.go`, `internal/deploy/deploy.go`, `xraycfg_test.go`, `classify_test.go`, `deploy.go` | `TestGenerateWSXHTTPTLS/NoneAndReality`、`TestTransportFromNetworksRecognizesWSXHTTP`、`TestClassifyConfigRecognizesBashTransportCombinations`；F02 183 pass；场景 reality ws+xhttp 安装 + `xray -test` rc=0；重装 transport 保持 `ws+xhttp` | 通过 |
| 2 | `xray generate --listen not-an-ip --allow-non-loopback` 返回 rc=0 并写文件 | `internal/xraycfg/xraycfg.go`, `xraycfg_test.go`, `F03_test.py` | `TestGenerateRejectsInvalidListenAddress`；F03 160 pass（rc=2、不落盘）；场景探针 `badWrote=false` | 通过 |
| 3 | 仅 `--cert` 或仅 `--cert-key` 可生成（Nginx 指向默认 key） | `internal/xraycfg/xraycfg.go`, `xraycfg_test.go`, `F02_test.py` | `TestGenerateRequiresCertAndKeyTogether`；F02 183 pass；场景 rc=2 零写入 | 通过 |
| 4 | 自动 shortId 8 hex < Bash 16 hex | `internal/xraycfg/xraycfg.go`, `xraycfg_test.go`, `reality_edit_test.go`, `F07_test.py` | `TestNewShortIDMatchesBashShape`；F07 94 pass（16 hex） | 通过（自动 shortId 已修；每用户 shortId 映射仍 P1） |
| 5 | Reality 额外传输分享 URI 使用 Reality 公共端口/security | `internal/xraycfg/share.go`, `internal/cli/xray.go`, `share_metadata_test.go` | `TestApplyShareMetadataDefaults*`（3 组）；场景 inbound 0/1/2 = reality:8443 / ws:10000 none / xhttp:11000 none；修复前后探针见 `prefix-probes.txt` | 通过（已对齐；由新单测+场景验证） |
| 6 | 重装 adopt 丢失 transport=`ws+xhttp` | `internal/deploy/deploy.go`, `classify_test.go` | 场景重装前后 metadata.transport 均 ws+xhttp；F02 | 通过 |
| 7 | bridge ACME 账号交接写到 `acme/acme/account.*`，原生 ACME 读不到 | `internal/legacybridge/bridge.go`, `bridge_test.go` | bridge 单测通过（`TestRewriteCrontabRemovesCertWriterOnlyAfterHandoff` 等）；`fix-tests.txt` | 通过（真实 acme.sh 未端到端） |
| 8 | 备份不含 acme/schedule 状态 | `internal/backup/backup.go`, `backup_test.go` | `TestCreateIncludesACMEAccountAndScheduleState`；场景 backup create/verify rc=0 | 通过（该缺陷）；备份范围仍 REGRESSION/P1（G12） |
| 9 | 恢复 `os.Rename` 跨文件系统失败；托管 Nginx 校验硬编码 `/usr/sbin/nginx -t` | `internal/backup/transaction.go`, `internal/cli/backup.go`, `backup_test.go` | `TestMoveRestoreFileFallsBackAcrossFilesystems`；场景篡改 verify rc=1、restore dry-run rc=0；全套 `go test ./...` 通过 | 通过（该缺陷；真实跨 FS 用单测/沙箱覆盖；确认/权限下限仍 P1） |
| 10 | 裸 `--` 后仍解析 `--yes`，削弱确认 | `internal/cli/cli.go`, `flags_double_dash_test.go` | `TestDoubleDashStopsFlagScanning`；场景 `xray logs clean -- --yes` rc=2 仍要求 `--yes` | 通过（该缺陷；backup restore 自身无确认仍 P1） |
| 11 | 40 列 en/fr/ru 节点菜单 warning/muted 行溢出 | `internal/cli/menu.go` | UX 216 例（6 语言×6 尺寸×6 屏）0 溢出、0 替换符、0 格式残留 | 通过 |
| 12 | Docker 镜像/Compose 缺 Go 状态卷 | `docker/Dockerfile`, `docker-compose.yml` | 静态核对哈希记录；本机无 Docker **未构建/未运行** | 静态完成，UNVERIFIED |

### 修复前/后对照摘要

- 修复前/后探针对照（真实二进制，证据 `evidence/prefix-probes.txt`）：
  - `--listen not-an-ip --allow-non-loopback`：pre `rc=0, wrote=True` → fix `rc=2, wrote=False`；
  - `--transport ws+xhttp`：pre `rc=2 unsupported transport` → fix `rc=0` 生成配置；
  - 自动 shortId：pre `48bd18cb`（8 hex）→ fix `bd75caeb8136e2e1`（16 hex）；
  - 40×24 节点菜单溢出：pre en 1 行(最大 45)/fr 3 行(最大 62)/ru 2 行(最大 46) → fix en/fr/ru 均 0 溢出（最大 36/37/36 < 40）；
  - 重装 adopt、`-- --yes`、ACME 路径、备份 acme/schedule、EXDEV 修复由单测/沙箱场景 `evidence/scenario.json` 与 `evidence/fix-tests.txt` 覆盖。
- 测试完善：F02 新增 ws+xhttp/`--port` 真实断言、F03 非法监听改拒绝断言、F07 16-hex 断言并删除重复正则；定向回归测试（含既有与新增）`fix-tests.txt` 29 项 PASS。

## 2. 复测命令与结果（最终二进制/提交）

| 命令 | 结果 | 证据 |
|---|---|---|
| `gofmt -l cmd internal tests` | 无输出（已格式化） | `evidence/gofmt.txt` |
| `go vet ./...` | 退出 0 | `evidence/go-vet.txt` |
| `go test -count=1 ./...` | 退出 0（新鲜全量重跑；全部包 ok/无测试包） | `evidence/go-test.txt` |
| `go test ... -run 'WSXHTTP|InvalidListen|ShortID|CertAndKey|ShareMetadata|Classify|MoveRestoreFile|CreateIncludesACME|DoubleDash|...' -v` | 29 PASS / 0 FAIL | `evidence/fix-tests.txt` |
| F02（root，xray v26.11.9） | 183 pass / 0 fail, rc=0 | `evidence/fixture-F02.out`（含 provenance 头） |
| F03（root） | 160 pass / 0 fail, rc=0 | `evidence/fixture-F03.out` |
| F07（root） | 94 pass / 0 fail, rc=0 | `evidence/fixture-F07.out` |
| 沙箱场景（root，隔离 root） | 安装/xray -test/share/user/guard/负例/备份/重装/双击绕过探针全部符合预期；stats rc=3（P1 仍开放） | `evidence/scenario.json/.txt` |
| PTY UX 矩阵 | 216 例 0 溢出/0 空/0 格式残留/0 替换符；特殊终端 0 溢出 | `evidence/ux-full.json` |
| i18n 审计 | 1582×6，0 缺失/0 空/0 原始 key/0 真占位符错配 | `evidence/i18n-audit.json` |
| 性能基准 | 见 10；原始数据 `evidence/perf.json` | `evidence/perf-summary.txt` |

## 3. 未修复项（明确记录，不伪造）

- **P1 未解决 45 项**（全部 P1 未完全关闭；其中 6 项已有部分修复 `17453135c`；自动统计见 `05-FEATURE-PARITY-STATS.json`）：UUIDv5、Reality 每用户 shortId/spiderX、stats 使能、RillML/Rill 菜单、Rill pin/两阶段卸载、自定义证书 `.user-managed` 保护、备份范围与恢复确认/权限下限、默认随机路径、自动更新仅 Go、旧 CLI flags/帮助、首启菜单向导、TLS 自动证书、Nginx/SNI Guard 真实部署、decoy 伪装站等（详见 05/06/09/13）。
- **P2**：GeoData 旧迁移/版本、fail2ban 模块/自定义规则、流量拦截预设/残留、bridge audit、Docker/systemd/netfilter/内核/Rill 真运行时/公共 CA/Bash 真迁移等未验证或缺失。
- **P3**：Go 1.27.4 与团队画像 Go 1.23 差异。
- 本轮未改变硬边界：未改 main、未合并 PR、未发 Release、未推 tag、未使用生产私钥、未改生产服务器、未改 upstream/vendor/third_party/lockfiles。
