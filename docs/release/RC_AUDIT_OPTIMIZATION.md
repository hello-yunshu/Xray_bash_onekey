# RC 全量审计与优化记录（2026-12-20）

本文件记录本轮在既有验收清单之外**不预设指向**的全量审计发现、修复与复审结果，
以及 i18n 延迟加载优化的前后对比证据。产品提交：
`1c05b26a831fc9781aadf2a791ef3b5522304c37`（分支 `work/go-hardening-parity-20261119`）。

原始证据位于 `tests/go-parity/evidence/rc-final-20261220/`，所有结论均可重跑复核。

## 1. 审计范围与方法

- 代码：Go `internal/`、`cmd/`、`go.mod`/`vendor` 一致性、CLI 帮助/文案、全新命令
  的错误路径与回滚；Bash 冻结在 `v3.3.6`（未改 `install.sh`、`scripts/` 的 Bash 逻辑）。
- 测试与门禁：全量 `go test`、`go test -race`、`go vet`、`gofmt`、`go mod verify`、
  28 项功能门禁、L0、P1 专项、网络异常/中转/BBR/迁移。
- 证据卫生：扫描证据目录是否包含 PEM 私钥或测试密钥；逐项脱敏后复核。
- 运行环境：宿主 Debian 13（无 systemd）、QEMU Debian 13 VM（systemd 257）、
  VM 内嵌套 Docker（无宿主 `CAP_SYS_ADMIN`，Docker daemon 运行在 QEMU guest 内；
  受宿主沙箱网络限制，镜像拉取走可达镜像源，构建 Xray 安装器时临时传入 `-p` 代理）。

## 2. 新发现的问题与处理

| # | 严重度 | 发现 | 根因 | 处理 | 复审 |
|---|---|---|---|---|---|
| A-01 | 中 | `idleleo xray cert status --json` 在密钥文件不存在时仍报告 `keyPresent=true`（P1-04 arm64 模拟运行时发现） | `host.Paths.Join` 对缺失的最后一段返回待写入路径而非错误，状态命令用 `err == nil` 判断存在性 | 在 [`internal/cli/cert.go`](../../internal/cli/cert.go) 显式 `Lstat` 且要求普通非符号链接文件；补单测 `TestCertStatusIsReadOnlyAndReportsMissing` 断言缺失时为 false | 单测通过；最终 arm64/amd64 证据均报告 `keyPresent=false` |
| A-02 | 高 | Docker 产品镜像（无 systemd，Go `container up` 管理进程）中执行 `idleleo xray uninstall --purge` 时，仍调用 systemd 兼容 shim，未停止 Go 管理的 xray 进程；直到 `container down` 或容器停止才释放端口 | `deploy.Uninstall` 只识别 systemd 单元路径，不识别 systemd-free 容器里的 direct 进程模式 | uninstall 在 `root="/"` 且 `container.DetectMode=direct` 时先调用 `container.Down` 停止受管进程与清理 pid，跳过 systemctl stop/disable 并对 `nginx.Uninstall` 传 `NoService`；新增单测 `TestUninstallDirectContainerStopsContainerRuntime` | P1-15 真实镜像复跑：`serviceStopped=true`，`uninstall` 后端口立即关闭，无 systemd shim 警告 |
| A-03 | 低 | EAB HMAC 校验接受标准 base64，而 lego 仅接受 base64url，导致校验通过后在建单阶段才失败 | CLI 预校验与 lego `decodeEABHmac` 不一致 | `decodeEABHMAC` 对齐 lego（仅 RawURL/URL base64），并在 CA 要求 EAB 时包装可操作提示 | `go test ./internal/acme` 通过；Pebble EAB 正/负向 51/0 |
| A-04 | 低 | Rill Release 资产下载无大小上限，异常/恶意源可写满磁盘后才校验摘要 | 直接 `io.Copy` | 增加 512 MiB 上限与 `.partial` 清理；仍以 SHA-256 校验后才执行 | `go test ./internal/rill ./internal/cli` 通过 |
| A-05 | 信息 | Docker 镜像中 `uninstall --purge` 后 `/var/log/xray`（及 `/etc/idleleo/conf`）目录保留并给出 “purge removal was incomplete” 警告 | 镜像 `VOLUME` 声明的匿名卷挂载点无法 `rmdir`（EBUSY）；受管文件本身已删除 | 记录为容器卷语义而非产品缺陷；P1-15 断言配置/元数据/二进制已移除且端口关闭 | 见 `p1-15-docker-image/` 与 `KNOWN_LIMITATIONS.md` §2 |
| A-06 | 信息 | 受限网络下 `docker build` 时 Xray 固定版本安装器无条件执行 `curl -x "$PROXY"`，空值会禁用代理 | 上游安装器（固定 ref `e741a4f...`）行为；生产网络不触发 | 不改仓库 `docker/Dockerfile`；仅在 QEMU 构建夹具中生成临时 `Dockerfile.local` 传入 `-p http://10.0.2.2:18080`，其余指令与最终镜像内容一致 | 镜像构建成功，P1-15 39/0 |
| A-07 | 信息 | `stats --reset --yes --json` 返回的 `stat` 中 `api-in` 自身计数会因统计查询再次增长 | Xray StatsService 的统计查询经过 API inbound，计数归属 `api-in` | 文档说明：`--reset` 清零匹配模式计数，随后复核查询会为 `api-in` 自身新增少量计数；F15 仅断言被测业务 inbound 归零，并单独记录完整前后值 | F15 通过（`reset-contract.json`） |

以上为代码/产品/环境层面发现；测试夹具自身在编写新 P1 脚本期间的缺陷（如
`docker exec` 未传 `-i` 导致 stdin Python 脚本为空、F22 对本地化错误只匹配英文）已在
对应脚本中修正，不涉及产品断言放宽。

## 3. 优化：i18n 目录延迟加载（启动、内存、并发）

**改动**：`internal/i18n` 不再在包 `init` 解析 1.4 MB 的嵌入 JSON（原耗时 ~12 ms、
~2.3 MB 分配）。改为首次使用时 `sync.Once` 加载；`FallbackNotice` 在目录尚未加载时对
受支持的六种语言直接返回空（完整性由 `TestCatalogHasEveryCanonicalMessageInAllLanguages`
与 `ValidateCatalog` 门禁保证）。机器可读/纯只读命令不再为一次未使用的本地化付出解析成本。

**测量**：`tests/go-parity/parity/scripts/bench_cli_startup.py`，同一构建参数
（`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -trimpath -s -w`），优化前 `/tmp/idleleo-p1`
（提交前构建）对比优化后 `/tmp/idleleo-opt`；各 25 次取中位数，RSS 由最小 C wait4 助手
测量；原始数据 `tests/go-parity/evidence/rc-final-20261220/optimization/startup-memory.json`。

| 命令 | 启动前 → 后 (中位) | 最大 RSS 前 → 后 | 说明 |
|---|---|---|---|
| `rill status --json` | **48.62 ms → 14.03 ms（−71%）** | **16.16 MB → 10.06 MB（−38%）** | 机器可读命令不再加载目录 |
| `xray cert status --json` | **37.69 ms → 14.14 ms（−62%）** | **16.12 MB → 10.17 MB（−37%）** | 同上 |
| `show --json` | 35.13 ms → 40.25 ms | 16.02 MB → 15.55 MB | 该命令在成功路径也会校验收敛/告警，受环境噪声影响 |
| `--version` | 34.55 ms → 29.96 ms | 15.92 MB → 15.21 MB | 仍需一次本地化，但分配减少 |
| `--help` | 39.78 ms → 32.99 ms | 15.79 MB → 15.31 MB | 同上 |
| 并行 16×`rill status --json`（4 并发） | **370.4 ms → 102.4 ms（3.62×）** | — | 适合脚本批量健康检查 |
| 并行 32×`rill status --json`（8 并发） | **562.3 ms → 258.2 ms（2.18×）** | — | 同上 |

**包体积**：优化前后发布二进制（`-trimpath -s -w`）均为 15,343,776 字节，无膨胀；
`packaging/build-go-release.sh` 生成的 amd64/arm64 制品哈希见
`docs/release/signing-handoff.md`。

## 4. 复审结果

- `gofmt -l cmd internal tests` 为空；`go vet ./...`、`go mod verify`、`go test ./...`、
  `go test -race ./...` 全部 `rc=0`（日志 `regression/`）。
- 28 项功能门禁单独顺序重跑结果、L0 83/83、双机 relay、netem、BBR、Phase 03 与 P1 专项
  见 `RC_ACCEPTANCE.md` 与 `tests/go-parity/evidence/rc-final-20261220/`。
- 证据目录已脱敏：P1-02/P1-15 的 `config-install.json` 中 `privateKey` 均为
  `<redacted-test-key>`；`pebble-config.json` 的固定测试 EAB HMAC 已替换为占位符；
  门禁 commands.log 中仅保留测试夹具临时生成的 Reality 测试键（非生产密钥，属原始输出）；
  不含任何 PEM 私钥或生产密钥。
- 未发现空实现/占位实现/假成功/静默失败；新增命令的失败路径（信任校验失败、安装器失败、
  管理器缺失、无权限、无效参数、DNS 钩子失败、EAB 缺失/错误、reload 失败回滚）均有
  非零退出码与测试覆盖。
