# Agent F — 可靠性与安全工程审计报告

- 审计对象：`Xray_bash_onekey` Go 管理器候选（`cmd/`、`internal/`）及关联 shell 产品代码
- 审计日期：2026-12-23
- 审计角色：独立第三方视角，只做只读审查；未修改任何产品代码或其他目录
- 交付物：`REPORT.md`、`findings.json`（F-01..F-07）、`evidence/`
- 工作根：`docs/release/pre-release-audit/final-deep-audit-20261222/work/F_SECURITY/`

## 1. 范围、方法与限制

### 1.1 审查重点
- 最小权限与文件权限：私钥/配置/备份/临时文件/锁目录/审计日志；证书与密钥保护；敏感信息脱敏；日志与错误输出。
- 外部进程调用：`sh -c`、argv 构造、环境继承、PATH；路径穿越/元字符；输入校验；下载完整性、重定向；更新/发布 manifest 验签；信任根与测试后门/故障注入开关；运行时覆盖。
- 原子写/事务/回滚/并发锁/幂等/超时/资源释放/失败状态一致性；假成功与被吞错误；systemd/nginx/firewall/ACME/Rill/backup 边界。
- 依赖版本/vendor 与已知漏洞（离线局部检查）；硬编码 secret/后门。
- 复核此前宣称已关闭的 SEC-01..12、GO-B-01..10 是否真正闭环，寻找遗漏。

### 1.2 方法
- 静态通读关键包源码（host、release、acme、backup、nginx、xrayartifact、componentupdate、change、rill、legacybridge、netcfg、schedule、store、clientprobe、geodata、doctor、container、deploy、cli、app）。
- 离线静态检查：`go vet ./internal/... ./cmd/...`（`GOFLAGS=-mod=vendor GOPROXY=off`），结果干净。
- 定向单测：`GOMAXPROCS=1 GOFLAGS=-mod=vendor GOPROXY=off go test -count=1`，安全相关包全部通过（见 `evidence/test-security-critical.txt`）。
- 依赖校验：`go mod verify` 全部通过；`go.mod` 直接依赖仅 lego v5.6.0、miekg/dns v1.1.73、x/sys v0.49.0。

### 1.3 限制
- 未联网，未对照 CVE/NVD/OSV 库做漏洞匹配；依赖风险仅做版本与来源局部判断（见 §7）。
- 未在真实 VPS/容器/上游设备上做动态行为验证；结论基于代码路径与离线测试。
- 不把代码风格问题计为安全缺陷；每条发现均给出路径/行号、触发条件、影响与修复建议。

## 2. 攻击面与信任边界

### 2.1 信任主体
| 主体 | 能力边界 | 信任来源 |
|---|---|---|
| 本机 root/操作员 | 触发安装、编辑、迁移、更新、签发证书；可传 CLI 参数与环境变量 | 物理/主机访问控制 |
| 远端上游（GitHub 发布、GeoData、Xray 官方包、ACME、DNS 提供商） | 提供 manifest、签名、digest、资产、证书 | 嵌入发布信任锚（Ed25519 公钥）、HTTPS、digest 锚定 |
| 本机服务账号（xray/nginx 组） | 只读运行配置/证书 | 文件属主与分层权限 |
| 子进程（bash/acme.sh、journalctl、su、qrencode、probe xray、container 服务） | 执行受管命令 | argv 白名单/固定 PATH/最小环境 |

### 2.2 主要攻击面
1. **发布产物供应链**：Nginx manifest（Ed25519 验签）、Rill SUMS（Ed25519 或 pin）、组件更新（manifest + digest + ELF 检查 + 健康回滚）、GeoData（自校验 sha256sum，无上游签名）、Xray 二进制（digest 锚定，可选 env pin）。
2. **本地配置注入**：域名/端口/路径/SNI/后端地址/传输路径进入 Nginx 配置与 Xray 配置；各解析函数做字符集与段校验。
3. **子进程边界**：少量路径仍继承完整父环境（F-02）；诊断/容器/探针进程缺超时或看门狗（F-06）。
4. **事务一致性**：变更事务走“锁 + journal + 候选暂存 + 校验 + 提交 + 回滚”；迁移桥接有独立 journal/快照/恢复记录。
5. **调试钩子面**：`--fault` 与 env 故障注入；app 路径已沙箱隔离，legacybridge 路径存在残留（F-01）。

### 2.3 写入门禁模型
- 非 `/` 根：必须是标记可丢弃沙箱（`RequireSandbox`）。
- 真实根：容器内需 `--container` + `IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY`；真实主机放行但每次写操作先写审计日志（`var/log/idleleo/system-writes.log`，0600），审计不可写则拒绝写入。
- 并发：`/run/lock/idleleo-update.lock` 单把锁；Bash 父进程持锁时经 `IDLELEO_UPDATE_LOCK_HELD=1` 仅在确实抢锁失败时放行，不作为裸 env 旁路。

## 3. 历史问题逐项复核（SEC-01..12 / GO-B-01..10）

状态定义：
- **CLOSED**：代码路径与承诺一致，复核未发现残留缺口。
- **CLOSED-R**：闭环但存在已记录的低风险残留（P3，见 §6）。
- **PARTIAL**：原宣称闭环但代码仍有未闭环项（详见 findings）。

| 编号 | 原问题摘要 | 复核结论 | 证据与说明 |
|---|---|---|---|
| SEC-01 | Nginx 发布 manifest 仅 digest/JSON，无签名校验 | **CLOSED** | `internal/nginx/artifact.go:250` `VerifyManifestSignature`；缓存路径 `:378` 同样验签；失败即 fail-closed。信任锚见 `internal/release/signature.go`。 |
| SEC-02 | Xray 产物 digest 自洽即可解压运行 | **CLOSED-R** | `internal/xrayartifact/artifact.go:288` 支持 env `IDLELEO_XRAY_PIN_SHA256` 独立锚定；默认仍 digest-only（上游无签名属于上游事实）。残留：版本 feed JSON 与二进制均无签名锚点。 |
| SEC-03 | 遗留 acme.sh 引导脚本未验签/未裁剪环境 | **PARTIAL** | `internal/cli/cert.go:516-545` 已强制 HTTPS、可选 digest pin、私有临时目录、`bash -n` 语法检查、bootstrap 最小环境；但 `runLegacyScript`（`:561-565`）仍继承完整父环境。见 F-02。 |
| SEC-04 | ACME 重载命令拼接 shell | **CLOSED-R** | `internal/acme/acme.go:985-1010` `parseReloadCommand` 拒绝 shell 元字符/解释器/env 赋值；argv 直 exec 不经 shell。残留：子进程继承父环境、无 `WaitDelay`（F-02/F-06）。 |
| SEC-05 | DNS 钩子未校验程序路径/权限 | **CLOSED-R** | `internal/acme/dns.go:44-62` Lstat、普通文件、可执行、禁 group/other 写、属主校验。残留：钩子子进程环境继承（F-02）。 |
| SEC-06 | WS/XHTTP/gRPC 路径可注入 Nginx 指令/穿越 | **CLOSED** | `internal/xraycfg/edit.go:380-430` `validateProxyPath` 拒绝空白/控制字符/元字符/`.`/`..` 段；路径与服务名共用校验。 |
| SEC-07 | 证书/私钥路径可指向任意文件 | **CLOSED-R** | `internal/xraycfg/edit.go:463-490` `ValidateConfigFilePath` 绝对路径/清理/元字符校验；调用点 `xraycfg.go:460-490`。残留：校验层未做存在性/普通文件 stat（由 `nginx -t`/启动失败兜底）。 |
| SEC-08 | 备份归档含私钥但解压未强制权限 | **CLOSED-R** | `internal/backup/backup.go:780-825` 剥离 group/other 写位，敏感文件强制 0600；`internal/backup/secure.go` 集中权限加固。残留：按文件名后缀分类，新增秘密文件类型可能漏判。 |
| SEC-09 | 组件更新重启失败不回滚 | **CLOSED** | `internal/componentupdate/update.go` 安装失败/重启失败走 `rollbackFailedUpdate`，三层恢复（候选→备份→状态）。 |
| SEC-10 | 下载跟随重定向、URL 凭据未拒 | **CLOSED** | 全部下载客户端走 `host.NewDownloadClient`（`internal/host/http.go:44-51` CheckRedirect 白名单）；nginx/xrayartifact 拒绝 URL 凭据。`speedtest.go` 默认客户端为残留（F-06）。 |
| SEC-11 | Rill 安装只比对同来源 SUMS | **CLOSED-R** | `internal/cli/rill.go:416-435` 无 pin 时强制 `SHA256SUMS.sig`  detached Ed25519 验签；资产 digest 校验；pin 路径锚定 bundle/helper。残留：pin 为操作员可选；无签名时依赖 `.sig` 端点可用。 |
| SEC-12 | 诊断输出泄露私钥/secret | **CLOSED-R** | `internal/host/exec.go:33-58` `RedactDiagnostic` 覆盖私钥块/secret 行/Authorization 等；审计日志按白名单保留标志、其余脱敏。残留：`host.Run` 主路径脱敏面偏窄（F-03）。 |
| GO-B-01 | identity/metadata 写失败静默分叉 | **PARTIAL** | `internal/deploy/edit.go:1170-1217` identity 写失败已返回错误；但 `updateMetadataAfterEdit`（`:1165-1167`）写失败仅记入 `rep.Warnings`，不向上传播，存在镜像分叉残留（P3，未单列为 finding，随 F-04 原子写项一并加固）。 |
| GO-B-02 | 回滚不重新应用服务配置 | **CLOSED** | `internal/change/change.go:195-222` 恢复旧字节后重新 `Service.Apply`；再失败置 `RECOVERY_REQUIRED`。 |
| GO-B-03 | 残留 Bash/sh 依赖 | **CLOSED-R** | Rill 安装经 `host.Run` 最小环境（`internal/cli/rill.go:242-266`）；acme.sh 为已记录的回落路径。残留：`runLegacyScript` 环境继承（F-02）。 |
| GO-B-04 | 故障注入钩子随产品发布，未隔离 | **PARTIAL** | app 路径 `internal/app/app.go:465` 真实根拒绝 `--fault`；`IDLELEO_RESTORE_FAULT` 仅在沙箱武装；`IDLELEO_UPDATE_LOCK_HELD` 仅在抢锁失败时放行。**但 legacybridge 的 6 处故障钩子未做真实根/沙箱守卫**。见 F-01。 |
| GO-B-05 | 发布校验信任根可被 env 替换 | **CLOSED-R** | `internal/release/signature.go:126-142` 非测试二进制拒绝 env 公钥；应急开关 `IDLELEO_ALLOW_TEST_PUBKEY=1` 可在生产二进制放行。残留：break-glass 开关应在生产构建说明中明确禁用/移除。 |
| GO-B-10 | 防火墙持久化失败仍放行规则 | **CLOSED** | `internal/netcfg/firewall.go:266-289` 持久化失败回滚运行时规则并恢复状态快照，fail-closed 返回错误。 |

### 3.1 复核结论汇总
- 真正闭环：SEC-01、04、05、06、09、10；GO-B-02、10。
- 闭环带 P3 残留：SEC-02、03、07、08、11、12；GO-B-03、05。
- 未闭环（需在发布前关注）：**F-01（P2，GO-B-04 残留）**；GO-B-01 metadata 写失败未传播（P3 残留）。

## 4. 发现汇总

详细字段（file:line、触发条件、影响、修复、证据）见 `findings.json`。

| 编号 | 级别 | 标题 | 分类 | 关联闭环 |
|---|---|---|---|---|
| F-01 | **P2** | legacybridge 迁移事务故障注入钩子未隔离到沙箱根，真实主机可被触发中途崩溃 | 故障注入/信任边界 | GO-B-04 残留 |
| F-02 | P3 | 部分子进程仍继承完整父环境（acme.sh 回落、acme reload、DNS 钩子） | 外部进程/环境继承 | SEC-03/05、GO-B-03 残留 |
| F-03 | P3 | host.Run 错误输出脱敏面偏窄，非私钥形态凭据可能进入日志 | 脱敏/日志 | SEC-12 残留 |
| F-04 | P3 | deploy.writeFileAtomic 临时文件固定名、无 O_EXCL、未强制 mode、无目录 fsync | 原子写/一致性 | SEC-13 残留 |
| F-05 | P3 | metadata.json 0644 权限（信息性：不含 UUID/私钥/shortId） | 文件权限 | SEC-07/08 同类观察 |
| F-06 | P3 | 部分下载客户端/子进程缺重定向防护、超时或看门狗 | 进程/下载/资源释放 | SEC-10/15/16、GO-B-09 残留 |
| F-07 | P3 | xraycfg/deploy 测试失败系环境预占端口，非产品缺陷（观察项） | 测试环境 | 无 |

### 4.1 P2 说明（F-01）
- **位置**：`internal/legacybridge/bridge.go:209,289,1037,1069,1166,1217`；写入门禁 `:78-83,174`；CLI 透传 `internal/cli/bridge.go:59,101`。
- **触发**：真实根运行 `bridge prepare --fault disk-full|crash-after-metadata` 或 `activate --fault after-activating|after-entry-switch|after-cron|after-schedule`。
- **影响**：产品二进制在真实主机可被故意触发迁移事务中途停摆，留下未决 journal 状态；与 app 路径“故障注入仅沙箱”承诺不一致。威胁为本地 root/操作员主动传参，非远程利用。
- **修复**：Prepare/Activate 入口在 `requireWriteAccess` 后仿 `app.beginSystemChange`，`opts.Fault != "" && Root == "/"` 直接拒绝；补真实根拒绝故障注入单测。

## 5. 正向检查（已正确实现的安全/可靠性项）

1. **发布信任锚**：Nginx manifest、Rill SUMS 走嵌入 Ed25519 验签；失败 fail-closed；缓存产物同样验签/验 digest。
2. **供应链完整性**：组件更新自校验 manifest 签名、digest、ELF 魔数；健康检查失败回滚上一版本；GeoData 限制体积、拒绝 HTML/JSON 占位、校验 sha256sum。
3. **权限分层**：identity 0600、ACME 账户目录 0700/密钥 0600、备份敏感文件 0600、审计日志 0600、审计目录 0750；私钥/证书替换为成对事务并带回滚。
4. **子进程硬化**：host.Run 固定 PATH、最小环境、超时、输出脱敏；journalctl/su/探针等 argv 直传不经 shell；Reload 命令拒绝 shell 元字符与解释器。
5. **事务与并发**：变更事务锁 + journal + 候选暂存 + 校验器 + 提交/回滚；锁持有冲突返回明确冲突错误；迁移桥接独立 journal/快照/恢复记录。
6. **门禁与审计**：写操作先审计后执行；容器双重确认；未知 CLI 标志值默认脱敏，审计行仅留白名单标志与 argv 哈希指纹。
7. **输入校验**：代理路径、配置文件路径、后端地址、域名/端口、jail 名等均有字符集/段格式校验，拒绝穿越与指令注入。
8. **测试隔离**：产品代码中的故障注入点经沙箱/锁状态条件武装；测试专用 env 钩子不进入生产分支主路径。
9. **依赖**：`go mod verify` 通过；vendor 完整；直接依赖数量少且版本较新；未发现硬编码私钥/令牌/后门账号。

## 6. P3 加固建议（按优先级）

1. **统一子进程环境**（F-02）：为 acme.sh 回落、reload、DNS 钩子构造最小环境（`PATH=host.FixedPATH`、`HOME=/`、`LANG/LC_ALL`），仅显式传必要变量。
2. **拓宽脱敏面**（F-03）：`host.Run` 错误信息统一走 `RedactDiagnostic`；补充 Bearer/Api-Key/Cookie/key=secret 正则。
3. **原子写收敛**（F-04）：临时文件 `CreateTemp` 随机名 + O_EXCL + Chmod + 文件/目录 fsync；失败清理。
4. **故障注入收口**（F-01 配套）：除真实根拒绝外，考虑将故障值编译进测试 seam，生产构建不含钩子分支。
5. **进程资源收口**（F-06）：诊断/探针/容器子进程统一 ctx 超时 + `WaitDelay`；容器模式增加存活复查与僵尸回收。
6. **权限一致性**（F-05）：metadata 与状态目录分层对齐 0640；确认与 Bash `install_config.json` 基线一致。
7. **可信根 break-glass**（GO-B-05 残留）：生产构建移除或编译期禁用 `IDLELEO_ALLOW_TEST_PUBKEY` 覆盖路径，文档写明应急流程。
8. **备份分类**（SEC-08 残留）：秘密文件识别从后缀清单改为“敏感目录/文件类型”规则，覆盖后续新增配置。

## 7. 依赖与已知漏洞局部检查（离线）

- `go.mod` 直接依赖：`github.com/go-acme/lego/v5 v5.6.0`、`github.com/miekg/dns v1.1.73`、`golang.org/x/sys v0.49.0`；间接依赖 backoff v5.0.3、go-jose v4.1.6、x/crypto v0.58.0、x/net v0.62.0、x/text v0.43.0、go-pkcs12 v0.7.4。
- `go mod verify`：all modules verified（`evidence/go-mod-verify.txt`）。
- 限制：离线环境未对照 NVD/OSV/GHSA；未发现版本明显过旧或已弃用的依赖。发布前建议联网跑一次 `go list -m all` 对照漏洞库复核。

## 8. 测试与静态检查证据

| 项 | 命令/结果 | 证据 |
|---|---|---|
| 静态检查 | `go vet ./internal/... ./cmd/...` 无输出（干净） | `evidence/go-vet.txt`（空输出=无告警） |
| 依赖完整性 | `go mod verify` all modules verified | `evidence/go-mod-verify.txt`、`evidence/go-mod-deps.txt` |
| 安全相关单测 | host/release/acme/backup/nginx/xrayartifact/componentupdate/change/rill/legacybridge/netcfg/schedule/store/clientprobe/geodata/doctor/container/cli 全部 ok | `evidence/test-security-critical.txt` |
| 环境端口冲突 | xraycfg/deploy 报 `port already in use`：8080=caddy(pid 46)，10080/10000=环境服务 | `evidence/test-port-conflict.txt`、`evidence/env-listeners.txt` |

### 8.1 未跑通项说明
- `internal/xraycfg`、`internal/deploy` 两包测试在本环境失败，原因是宿主预占固定测试端口（非代码缺陷）；已在 F-07 记录，建议测试改用动态空闲端口。
- 其余包测试结果见 `evidence/test-security-critical.txt`。

## 9. 未覆盖与遗留风险

- 未做真实主机/容器动态渗透；上游服务行为（ACME、DNS、GeoData、GitHub CDN）未联网复核。
- shell 基线脚本（`install.sh`、`scripts/`）仅做粗扫；深度 shell 审计由对应审计角色覆盖。
- 原 SEC-13..23 中定级 P3 的加固项（容器看门狗、probe 退出码、UUID 格式校验、origin 白名单、TLS 链校验、GeoData 版本基线、schedule 配置 mode、ACME 账户迁移事务性、vendor 漏洞扫描）本次复核确认仍以残留形式存在，对应条目见 `findings.json` F-06/F-07 及历史审计文档。
