# 可靠性与安全工程审计报告（独立审计员 F）

- 审计轮次：round-20261222
- 仓库：`github.com/hello-yunshu/Xray_bash_onekey`
- 基线提交：`a9e8564672281daeae9c7b4467f25023c836e59c`（docs(audit): record successful RC pre-release, cleanup and final dispositions (#241)）
- 审计日期：2026-12-22（Asia/Shanghai）
- 审计范围：防御性代码审查，覆盖 ① 文件/目录权限、私钥/证书保护、identity/state 文件、umask、临时文件与清理；② 敏感信息脱敏；③ 路径处理与输入校验（路径穿越、shell 注入、`exec.Command` 参数注入、文件名/域名/端口/URI 校验）；④ 外部进程调用超时/退出码/错误处理；⑤ 下载与更新完整性（HTTPS/checksum/签名 fail-closed、降级/重放、并发更新锁、原子替换）；⑥ 原子写入、文件锁、并发一致性、事务边界、失败回滚；⑦ 非受管资源保护；⑧ 依赖版本与已知漏洞线索；⑨ 硬编码密钥/调试后门/危险默认值。
- 运行环境约束：2 vCPU / 4 GB，无 root；无 Docker/systemd/nginx/xray/qrencode；Go 1.27.4。审计为只读，未改动产品代码或其他文档；涉及网络/宿主机的测试均在隔离 user namespace（`unshare -rmun`，临时 tmpfs）内完成。
- 配套证据：同目录 `audit-security-evidence.txt`（原始命令输出、`go vet`/`go test` 结果、探针输出、代码锚点摘录）；探针源码：`audit_probe/main.go`。

## 1. 结论摘要

| 等级 | 数量 | 编号 |
|---|---:|---|
| P0（阻断/可被远程直接利用） | 0 | — |
| P1（发布阻断级缺陷） | 1 | SEC-01 |
| P2（应在发布前修复/加固） | 11 | SEC-02 … SEC-12 |
| P3（加固项/边界健壮性） | 12 | SEC-13 … SEC-24 |
| 合计抽样定位 | 24 | 满足“至少抽样 20 个高风险点”要求 |

总体判断：仓库在事务边界、原子写入、密钥文件权限、清单 URL 策略、目录穿越防护、子进程环境脱敏等方面具备较成熟的受控设计；`internal/change`、`internal/release`、`internal/backup`、`internal/host` 等包的关键路径均有快照/回滚与 fail-closed 校验。主要残余风险集中在**供应链完整性**（Nginx/Xray/Agent 二进制与 acme.sh 启动脚本缺少签名或锚定校验）、**少量配置/路径字段校验偏弱**（XHTTP/WS 路径、证书路径、服务名、分享链接导入），以及**部分外部进程调用缺少超时/看门狗/回滚语义**。未发现硬编码私钥、调试后门、默认弱口令或可被远程触发的 shell 注入点。

### 1.1 已验证通过的关键控制（抽样）

- 身份/状态/账户私钥落盘为 `0600`，原子写入并 fsync：`internal/store/identity.go:93`、`internal/acme/acme.go:515,550`、`internal/acme/lego.go:515,550`。
- 自更新 `internal/release`：flock 并发锁（`internal/host/lock.go:22-51`）、大小+SHA256+ELF 三重校验、备份、原子替换、健康检查失败回滚、状态写入失败回滚（`internal/release/release.go:518-600, 827-855`）。
- 组件更新 `internal/componentupdate`：清单经 `release.VerifyManifest` 内嵌 Ed25519 签名校验（`internal/componentupdate/manifest.go:76`）；HTTP 客户端禁止 https→http 降级重定向（`internal/componentupdate/manifest.go:169-185`）。
- 清单 URL 策略：强制 HTTPS，纯 HTTP 仅允许环回测试源，拒绝内嵌凭据与非白名单 scheme（`internal/release/release.go:204-241`；探针已实测）。
- 路径穿越防护：`host.Join` 拒绝绝对路径、`..`、符号链接（`internal/host/paths.go:22-53`）；备份归档条目与 tar 解压拒绝 `..`/重复条目/危险符号链接（`internal/backup/backup.go:760-795`）；Rill 包解压成员白名单 + `O_EXCL` + `0600→0700`（`internal/rill/rill.go:155-232`）。
- 子进程环境脱敏：`host.Run` 使用固定 PATH、剥离父环境敏感变量、输出按字段名/URL/Authorization/Cookie 脱敏（`internal/host/exec.go:72-128`）。
- 自定义证书防覆盖：`acme.Issue` 对已有且非本管理器签发的证书拒绝覆盖（`internal/acme/acme.go:138-162`），调度续期沿用该保护（`internal/schedule/schedule.go:889-930`）。

## 2. 发现明细

> 字段说明：**位置** 格式为 `文件:函数:行号`；**验证状态** 取值：`探针已验证`（隔离环境运行探针/测试，原始输出见证据文件）、`静态代码复核`（仅代码走读，未在无 root 下复现运行时行为）、`测试套件回归通过`（相关包测试在隔离 namespace 内全绿）。

### SEC-01 — P1：Nginx 发布清单缺少签名校验，供应链信任链断裂

- **位置**：`internal/nginx/artifact.go:ParseManifest:230-258`、`internal/nginx/artifact.go:DownloadVerified:288-307`。
- **代码证据**：
  - `ParseManifest` 仅做 JSON 反序列化、`schema_version`、版本号格式、tag、arch 去重校验；`validate` 仅校验 `size_bytes`、`SHA256`、`BinarySHA256` 形态。整个包内没有 `VerifyManifest`/签名字段/公钥比对调用（证据文件“static evidence: HTTP clients / redirect guards / manifest signature”）。
  - 对照：管理器自更新在 `internal/release/release.go:346` 调用 `VerifyManifest`；组件更新在 `internal/componentupdate/manifest.go:76` 调用 `release.VerifyManifest`。
- **利用/故障场景**：GitHub Release、CDN 或镜像源被攻陷，或安装链路存在中间人，攻击者可替换 Nginx 清单与 tarball；清单内自带的 SHA256 只是“自洽摘要”，无法证明清单与二进制来自受信发布者。安装时该二进制以服务身份运行。
- **影响**：供应链投毒可导致被托管主机执行任意代码；与已签名的管理器/组件更新通道相比，Nginx 通道是信任链上未闭合的一环。
- **修复建议**：复用 `internal/release` 的 Ed25519 签名机制，为 Nginx 清单提供内嵌签名或 detached 签名，`DownloadVerified` 在摘要校验前先 fail-closed 校验签名；无签名/签名不符即拒绝安装。
- **验证状态**：静态代码复核（清单解析与校验路径已逐行走读；证据锚点见 F-01 摘录）。

### SEC-02 — P2：Xray 二进制仅以上游 `.dgst` 摘要校验，无签名/信任锚

- **位置**：`internal/xrayartifact/artifact.go:download:242-257`、`publishedSHA256:303-319`。
- **代码证据**：归档与 `.dgst` 均从同一 release base 下载；摘要比对失败 fail-closed，ELF 机器架构在解压后校验（`artifact.go:236-241`），但流程中不存在签名校验或公钥锚定。版本端点 JSON 同样未签名。
- **利用/故障场景**：上游发布渠道被篡改，或下载链路被劫持，攻击者可提供自洽摘要的恶意 Xray 二进制；现有校验只能发现截断/损坏，不能发现仿冒发布。
- **影响**：恶意核心代理二进制可被安装并以服务身份运行；属于与 SEC-01 同类的供应链加固缺口。
- **修复建议**：为 Xray 发布制品引入与管理器一致的签名/锚定校验；至少在文档与发布流程中明确该通道的信任假设，并在安装日志中标注“仅摘要校验”。
- **验证状态**：静态代码复核。

### SEC-03 — P2：acme.sh 启动脚本下载后直接由 bash 执行，无完整性校验；子进程继承完整父环境

- **位置**：`internal/cli/cert.go:bootstrapLegacyACMESh:478-520`；环境继承点 `internal/cli/cert.go:516-518`。
- **代码证据**：
  - 默认从 `https://get.acme.sh` 拉取脚本，`io.LimitReader` 限 5 MiB，写入 `acme-bootstrap.sh`（`0700`）后 `exec.CommandContext(ctx, "bash", bootstrap, "email=")` 执行；脚本内容未做 checksum/签名校验。
  - `cmd.Env = append(os.Environ(), "HOME="+homeDir)`：下载脚本继承父进程全部环境变量（可能含令牌、EAB HMAC、TSIG 密钥等）。
- **利用/故障场景**：源站/CDN 被攻陷或 DNS/链路被劫持，返回恶意 shell；脚本在管理器特权上下文中执行，且可读取继承到的敏感环境变量。
- **影响**：供应链投毒 + 环境泄露叠加，可导致凭据外泄与任意命令执行。
- **修复建议**：对启动脚本锚定已知 SHA256（或走签名清单），校验失败拒绝执行；为子进程裁剪环境，仅注入 `PATH`/`HOME`/必要 ACME 变量；脚本执行结束后清理（当前已有 `defer os.Remove`）。
- **验证状态**：静态代码复核（证据锚点 F-03 摘录）。

### SEC-04 — P2：ReloadCommand 自由文本经 `sh -c` 执行，缺少白名单/参数化校验

- **位置**：`internal/acme/acme.go:runReload:990-996`；命令来源 `internal/cli/cert.go:185`。
- **代码证据**：`cmd := exec.CommandContext(ctx, "sh", "-c", command)`；`command` 直接取自 `--reload-command`（或配置），未做命令白名单、路径固定化或参数拆分。
- **利用/故障场景**：该字段由操作员配置，威胁边界较低；但自由文本进入 shell 解释器后，命令串中的元字符（`;`、`&&`、`$()`、重定向）会被 shell 解析。若配置文件被非特权用户间接改写，或录入时混入拼接内容，可绕过固定 PATH 与环境裁剪的防护意图。
- **影响**：重载环节存在命令注入面；错误输出仅回传最后一行，失败定位受限。
- **修复建议**：将重载命令固定为 `systemctl reload <unit>` 等受管形式，或解析为 `argv` 后经 `host.Run` 执行；禁止任意 shell 字符串；记录命令名与参数，不回显敏感环境。
- **验证状态**：静态代码复核。

### SEC-05 — P2：DNS hook 接受相对路径，且不校验属主/组可写性

- **位置**：`internal/acme/dns.go:newDNSProvider:238-249`。
- **代码证据**：`os.Lstat(hook)` 后拒绝符号链接、要求常规文件与可执行位；但未要求绝对路径，也未检查属主/组是否可写（`info.Mode().Perm()&0o020` 或属主匹配）。
- **利用/故障场景**：同主机低权限用户可向相对路径或组可执行 hook 放置/替换脚本；续期时 hook 以管理器身份被 `exec.CommandContext(runCtx, p.program, action, fqdn, value)` 执行（`internal/acme/dns.go:72`）。
- **影响**：本地提权面；hook 内容被篡改后可窃取 ACME 凭据或操纵 DNS 解析。
- **修复建议**：要求 hook 为绝对路径；校验属主为 root/受管用户，去掉组/其他可写位；落盘前做一次非符号链接常规文件校验。
- **验证状态**：静态代码复核（证据锚点 F-05 摘录）。

### SEC-06 — P2：XHTTP/WS 路径校验过弱，Nginx `location` 模板可被指令元字符注入

- **位置**：`internal/xraycfg/edit.go:ValidateXHTTPPath:399-407`；模板插值 `internal/xraycfg/xraycfg.go:1139`、`:1156`、`:1177`。
- **代码证据**：校验仅拒绝空值与空白/控制字符；未拒绝 `;`、`{`、`}`、`#`、`$`、`%`、`..` 等。该值经 `fmt.Fprintf(&sites, "    location %s {")` 直接进入 Nginx 站点配置。
- **利用/故障场景**：路径录入 ` /x;}` 或包含 `#`/`$` 等片段，可改变生成的 Nginx 配置结构（注释截断、指令越界、上游/匹配规则被改写）；当前虽有 `nginx -t` 校验兜底，但配置文本注入面仍然存在。
- **影响**：Nginx 配置被非预期改写，可能导致路由绕过、监听面扩大或证书/反代规则异常。
- **修复建议**：路径采用白名单字符集（`/[A-Za-z0-9._~/-]+`），拒绝 `;{}#$%` 与 `..`；与 `ValidateGRPCServiceName`（`internal/xraycfg/edit.go:382-394`，已被探针验证可拒绝 `;`）对齐严格度。
- **验证状态**：探针已验证（`audit_probe/main.go`：`/x;}`、`/x}#`、`/..%2f`、`/x$evil` 均被接受，返回 `nil`；证据文件“standalone validator probe”）。

### SEC-07 — P2：证书/密钥原始 CLI 路径未做字符与存在性校验即写入 Nginx 配置

- **位置**：`internal/cli/xray.go:1253-1258`；模板 `internal/xraycfg/xraycfg.go:1202-1203`。
- **代码证据**：`--cert`、`--cert-key` 原始值直接赋给 `spec.CertFile/KeyFile`，随后经 `ssl_certificate %[2]s;`、`ssl_certificate_key %[3]s;` 直接插值进入 Nginx 站点配置；未做路径规范化、元字符过滤或文件存在性校验。注：`server_name` 已由 `compat.RelayIsValidHost` 校验（`internal/xraycfg/xraycfg.go:489-495`），不在本发现范围内。
- **利用/故障场景**：证书路径中混入 Nginx 元字符或异常片段（分号、花括号、注释符、相对路径），可污染生成配置；相对路径在不同工作目录解析结果不一致。
- **影响**：站点配置异常、证书加载失败或规则被改写；与 SEC-06 同属模板注入面。
- **修复建议**：证书路径校验为受管目录下的常规文件（复用 `host.Join` 语义）；拒绝含分号/花括号/注释符的取值；写入前确认文件存在且为常规文件。
- **验证状态**：静态代码复核（证据锚点 F-07 摘录）。

### SEC-08 — P2：备份恢复沿用归档头部权限位，未对敏感文件设置权限下限

- **位置**：`internal/backup/backup.go:restoreArchive:787`。
- **代码证据**：`os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777)`；恢复时按归档模式落盘，未区分私钥/证书/配置，也未对 `.key`/身份文件强制 `0600` 下限。
- **利用/故障场景**：被篡改或历史遗留的归档中，私钥/身份文件模式为 `0644`/`0664`；恢复后该文件对本机其他用户可读，敏感 material 泄露。
- **影响**：恢复动作反而放宽权限，导致密钥/身份泄露；与 O-08 结论一致。
- **修复建议**：恢复后按文件名/角色重加固（私钥与身份 `0600`，证书 `0644`），忽略归档中过宽的可写位；恢复清单中标记敏感文件并校验权限下限。
- **验证状态**：静态代码复核（证据锚点 F-08 摘录）。

### SEC-09 — P2：组件更新后服务重启失败仅记警告，不回滚新二进制

- **位置**：`internal/componentupdate/update.go:177-183`。
- **代码证据**：健康检查通过后，`--no-restart` 或 systemd 不可用时记警告；`restart(ctx, spec.Component)` 失败只进入 `report.Warnings`，未触发 `restore(...)` 回滚。
- **利用/故障场景**：新二进制安装成功但服务未能重启（单元失败、端口冲突、配置不兼容），磁盘上已是新版本，运行进程仍是旧版本或已退出；后续状态/日志与实际运行不一致，排障困难。
- **影响**：升级后出现版本/进程漂移；故障面从“安装失败”退化为“静默不一致”。
- **修复建议**：重启失败应纳入回滚判定（恢复备份二进制并再次 reload/start）；若选择不回滚，需在报告与告警中明确标注“新版本已落盘、服务未重启”，并提供一键恢复路径。
- **验证状态**：静态代码复核（证据锚点 F-09 摘录；组件更新包测试在隔离 namespace 内全绿）。

### SEC-10 — P2：下载类 HTTP 客户端缺少重定向降级防护（https→http 未拦截）

- **位置**：`internal/xrayartifact/artifact.go:get:266-283`；`internal/nginx/artifact.go:111,220,293`；`internal/geodata/geodata.go:32`；`internal/cli/rill.go:30`。
- **代码证据**：上述客户端均为默认 `http.Client`（仅设 Timeout），未设置 `CheckRedirect`；Go 默认允许跟随重定向且不阻断 scheme 降级。对照 `internal/componentupdate/manifest.go:173-185` 已实现 https→http 拒绝与重定向次数上限。
- **利用/故障场景**：链路或镜像源被劫持，将 HTTPS 资源 302 到 HTTP 镜像；后续下载内容在明文通道中被替换，摘要/签名若在同一通道获取也可能被联动篡改。
- **影响**：下载完整性暴露在中间人/降级攻击面。
- **修复建议**：统一复用组件更新通道的 `CheckRedirect`（禁止 scheme 降级、限制跳转次数、拒绝内嵌凭据）；对关键制品可选校验 TLS 证书锚点。
- **验证状态**：静态代码复核（证据“HTTP clients / redirect guards / manifest signature”）。

### SEC-11 — P2：Rill 信任锚（pin）可选，SHA256SUMS 自身未签名；制品与清单分次下载存在 TOCTOU

- **位置**：`internal/cli/rill.go:rillInstallCommand:372-430`；下载助手 `internal/cli/rill.go:rillDownload:25-58`。
- **代码证据**：`--pin` 未提供时 `pin == nil`，仅校验 `SHA256SUMS` 内记录的 bundle/helper 摘要；SUMS 与制品从同一 base 分次下载，期间基线可被替换。
- **利用/故障场景**：发布渠道被攻陷后，攻击者可轮换 SUMS 与对应制品；无 pin 时缺少独立信任锚。分次下载窗口内也可能出现“清单 A、制品 B”的不一致组合。
- **影响**：Agent 安装链信任强度弱于自更新通道；投毒后可植入恶意助手/捆绑包。
- **修复建议**：为 SUMS 提供签名校验；pin 作为独立锚定缺失时给出显式告警并要求确认；bundle 与 helper 摘要应在同一受信清单内一次性绑定。
- **验证状态**：静态代码复核（证据锚点 F-18 摘录）。

### SEC-12 — P2：敏感信息脱敏依赖字段名/URL 正则，存在覆盖缺口

- **位置**：`internal/host/exec.go:secretLine:41`、`probeQuerySecret:42`、`authorizationValue:43`、`cookieHeaderValue:44`、`credentialField:45`。
- **代码证据**：脱敏规则按已知字段名（privateKey/password/token/uuid/id/api-key/access-token/…）与 URL 查询参数（pbk/sid）匹配；非标准命名的密钥字段、自由文本消息中的敏感值、新出现的凭据类型不会被 scrub。
- **利用/故障场景**：子进程输出/错误信息中夹带未覆盖字段名的密钥或 EAB/TSIG material，会原样进入诊断转储、审计日志或告警详情。
- **影响**：敏感信息在日志/诊断产物中残留；访问诊断导出的人员可读到凭据。
- **修复建议**：梳理配置中全部敏感字段并纳入脱敏表；对结构化输出按字段白名单渲染，而非事后正则擦除；增加“密钥形态”兜底正则（如长 hex/base64 片段、PEM 块）；定期用样例输出回归校验。
- **验证状态**：静态代码复核（证据锚点 F-19 摘录）。

### SEC-13 — P3：部署包原子写入使用固定临时名、未用 O_EXCL，存在并发/权限残留竞态

- **位置**：`internal/deploy/deploy.go:writeFileAtomic:1570-1592`。
- **代码证据**：`tmp := path + ".tmp"`；`os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)`。未使用 `O_EXCL`；若 `.tmp` 已存在且权限更宽，打开后不会收紧权限；并发两次写同一目标会互相覆盖临时文件；结束后未做目录 fsync。
- **利用/故障场景**：并发配置变更/重试叠加，临时文件被交叉写入；崩溃前 `.tmp` 残留权限偏宽。
- **影响**：偶发配置损坏或临时文件权限不合规；断电/崩溃后一致性弱于 `internal/release/release.go:writeAtomic`（后者同样有固定 tmp，但配合目录 fsync）。
- **修复建议**：临时文件改用 `O_EXCL` + `0600` 创建，再按目标模式 `Chmod`；写后 fsync 文件与目录；失败时清理 `.tmp`。
- **验证状态**：静态代码复核（证据锚点“deploy writeFileAtomic”摘录）。

### SEC-14 — P3：更新锁父目录权限 0755；回滚备份仅单代际

- **位置**：`internal/host/lock.go:24`；`internal/release/release.go:530-555`（`.previous` 备份）、`internal/release/release.go:827-855`。
- **代码证据**：锁目录 `os.MkdirAll(filepath.Dir(path), 0755)`；备份文件 `installPath + ".previous"` 仅保留上一代，再次安装覆盖旧备份；`.tmp` 固定名。
- **利用/故障场景**：同机低权限用户可遍历锁目录（若锁路径位于非受管目录）；新版本安装后回滚失败时，缺少更早一代可用备份。
- **影响**：权限与回滚代际加固不足；非直接安全漏洞。
- **修复建议**：锁目录收紧为 `0700`；保留多代际备份（轮转）或在状态文件中记录可回滚制品清单。
- **验证状态**：静态代码复核（证据锚点 F-12 摘录）。

### SEC-15 — P3：容器模式子进程脱离托管，仅 120 ms 启动存活探测，无周期看门狗

- **位置**：`internal/container/runtime.go:Start:278-310`。
- **代码证据**：`cmd.Start()` 后写 pidfile，`time.Sleep(120*time.Millisecond)` 调 `alive(pid)`；子进程 stdout/stderr 重定向到日志文件；后台 `go func(c *exec.Cmd){ _ = c.Wait() }(cmd)` 仅回收，不做周期健康检查。无 `Context`/`WaitDelay` 绑定。
- **利用/故障场景**：子进程启动后不久崩溃，管理器仍将其记为 `Started`；pidfile 与实际进程漂移，后续 `Down`/状态判断失真。
- **影响**：容器托管模式下故障检测滞后；可靠性边界不足。
- **修复建议**：增加周期性存活/健康探测；子进程退出后更新报告与 pidfile；为子进程绑定可取消上下文，退出时级联回收。
- **验证状态**：静态代码复核（证据锚点 F-13 摘录；容器包测试在隔离 namespace 内全绿）。

### SEC-16 — P3：Reality 探针停止时忽略退出码，未设 WaitDelay，探针时长无硬上限

- **位置**：`internal/deploy/reality_probe.go:stop:412-427`；启动 `internal/deploy/reality_probe.go:400`。
- **代码证据**：`e.cmd.Process.Kill()` 后 `_ = e.cmd.Wait()`，不检查退出状态；探针命令经上下文派生，但停止阶段未用 `WaitDelay` 等待子进程真正退出。
- **利用/故障场景**：探针子进程卡死/挂起，`Kill` 后未确认回收；临时目录与端口残留，重复运行时冲突。
- **影响**：探针资源清理不彻底，偶发端口/临时目录占用。
- **修复建议**：停止流程记录退出码与回收结果；使用 `cmd.WaitDelay` 兜底；超时后清理临时目录与套接字。
- **验证状态**：静态代码复核（证据锚点 F-14 摘录）。

### SEC-17 — P3：RillML 执行前仅 `os.Stat`，未做常规文件/非符号链接校验

- **位置**：`internal/rill/uninstall.go:RillML:321-340`。
- **代码证据**：`cli := rooted(root, RelBinary)`；`os.Stat(cli)` 存在即 `exec.CommandContext(ctx, cli, args...)`。未复用 `internal/rill` 中已有的 `ValidateScriptFile` 式校验（非符号链接、常规文件）。
- **利用/故障场景**：被执行二进制被替换为符号链接或非常规文件时，管理器跟随执行；与 hook 校验（SEC-05）标准不一致。
- **影响**：本地篡改面；非远程漏洞。
- **修复建议**：执行前统一走 `ValidateScriptFile` 等价校验（`Lstat`、拒绝 symlink、常规文件、可执行位）。
- **验证状态**：静态代码复核（证据锚点 F-17 摘录）。

### SEC-18 — P3：分享链接导入不校验 UUID 形态，SNI/路径/服务名未消毒即写探针配置

- **位置**：`internal/clientprobe/clientprobe.go:ParseShareURI:65-96`。
- **代码证据**：`UUID: u.User.Username()`；仅判断 `link.UUID == ""`，未做 RFC 4122 形态校验；`SNI/Path/ServiceName` 直接取自查询参数，未走域名/路径白名单。
- **利用/故障场景**：粘贴含畸形 UUID 或异常路径/服务名的链接，探针配置生成时缺少前置校验；探针虽在本地临时目录运行，但异常值会进入下游 `xray run` 配置与日志。
- **影响**：探针配置合法性弱；错误信息/日志中可能残留未消毒字段。
- **修复建议**：UUID 复用 `xraycfg.validUUID`（`internal/xraycfg/xraycfg.go:1624-1631`）；SNI 走域名白名单，路径/服务名复用 SEC-06 的严格校验。
- **验证状态**：探针已验证（`not-a-uuid` 被接受，证据“standalone validator probe”）。

### SEC-19 — P3：探针 origin 接受内嵌 URL 凭据，且未限制内网/环回/元数据地址

- **位置**：`internal/clientprobe/clientprobe.go:parseOrigin:217-238`。
- **代码证据**：`url.Parse` 后仅校验 scheme 为 `http`、`Host` 非空；未检查 `u.User`（内嵌用户名/密码），未对目标地址做环回/私网/链路本地地址排除。
- **利用/故障场景**：探针目标被指向内网服务或云元数据端点；URL 内嵌凭据会随请求发送到任意主机；探针在本机执行，但其网络可达面可能超出预期。
- **影响**：内网探测/凭据外发风险；诊断工具被误用为内网扫描器。
- **修复建议**：解析并拒绝 URL userinfo；默认禁止环回/私网/链路本地地址（显式 `--allow-local` 时放开并记录）；对目标 Host 做域名/IP 白名单校验。
- **验证状态**：静态代码复核（证据锚点 F-16 摘录；探针包测试在隔离 namespace 内全绿）。

### SEC-20 — P3：连通性/质量探针 TLS 握手无条件跳过证书校验

- **位置**：`internal/deploy/balance.go:348`、`internal/deploy/tls.go:126`、`internal/doctor/doctor.go:565`。
- **代码证据**：三处 `tls.Config{..., InsecureSkipVerify: true}`；仅做服务名/版本或证书叶子比对，不校验链与主机名。`internal/acme/lego.go:98` 的跳过校验由操作员 `cfg.Insecure` 开关控制（默认关闭），与上述无条件探针不同。
- **利用/故障场景**：探针链路被中间人出示任意证书；探针可能误判 TLS 可达性，或把伪造叶子当作“与配置一致”。
- **影响**：诊断结论可信度受限；不直接改变生产加密通道。
- **修复建议**：探针默认校验证书链；仅在显式“忽略证书”模式下跳过，并在结果中标注“未校验证书”；叶子比对作为附加项而非替代。
- **验证状态**：静态代码复核（证据锚点 F-21 摘录）。

### SEC-21 — P3：GeoData 刷新无最低版本/防降级检查，存在旧制品重放可能

- **位置**：`internal/schedule/schedule.go:geodataJob:1086-1100`；下载 `internal/geodata/geodata.go:Fetch:37-58`。
- **代码证据**：`ResolveVersion` 解析 latest 或自定义 tag；`Fetch` 校验 `.sha256sum` 后暂存、`ValidateStaged` 校验、失败回滚快照；流程中不比对已部署版本，也不拒绝低于基线的 tag。
- **利用/故障场景**：镜像/缓存源重放旧版 GeoData（旧路由表可能含过期或已知问题条目）；摘要自洽即可通过，缺少版本下限锚定。
- **影响**：旧数据被重新安装；情报/路由覆盖面回退。
- **修复建议**：记录已部署版本，刷新时拒绝降级；对自定义 tag 做来源与版本基线校验。
- **验证状态**：静态代码复核（geodata/schedule 包测试在隔离 namespace 内全绿）。

### SEC-22 — P3：调度配置写入沿用既有文件权限位，被放宽的模式会跨更新保留

- **位置**：`internal/schedule/schedule.go:SetCertTarget:800-808`。
- **代码证据**：`info, err := os.Stat(cfgPath)`；`writeAtomic(cfgPath, out, info.Mode().Perm())`。若调度配置文件历史上被置为 `0644`/`0664`，后续每次写入都保留该偏宽模式。
- **利用/故障场景**：配置文件可能含入站 UUID、路径等信息；权限被放宽后本机其他用户可读。
- **影响**：本地信息泄露面；非直接远程漏洞。
- **修复建议**：状态/配置文件写入固定安全模式（如 `0600`），不沿用历史 mode；对现有文件在首次写入时收紧权限。
- **验证状态**：静态代码复核（证据锚点 F-22 摘录）。

### SEC-23 — P3：旧版 ACME 账户迁移按文件分步，部分失败后缺少整步回滚

- **位置**：`internal/acme/acme.go:migrateLegacyAccount:940-958`。
- **代码证据**：逐个条目 `Rename`（失败时回退读源文件→写目标→删源）；若 `account.key` 已迁移而 `account.json` 步骤失败，旧目录与新目录处于拆分状态，没有整步快照回滚。
- **利用/故障场景**：迁移中途失败（权限、IO、中断），账户状态不一致；后续续期可能找不到完整账户材料。
- **影响**：账户迁移可靠性不足；极端情况下需要人工修复状态文件。
- **修复建议**：迁移前快照旧账户材料，失败后整体回滚到旧目录；目标状态校验通过后再清理旧目录，并在日志中记录迁移阶段。
- **验证状态**：静态代码复核（证据锚点 F-24 摘录）。

### SEC-24 — P3：依赖与工具链版本盘点（不据此断言 CVE）

- **位置**：`go.mod`；`go.sum`；`vendor/`。
- **代码证据**（去重后版本，证据文件基线段）：
  - Go 工具链：`go 1.27.4`。
  - `github.com/go-acme/lego/v5 v5.6.0`；`github.com/go-jose/go-jose/v4 v4.1.6`；`github.com/miekg/dns v1.1.73`；`github.com/stretchr/testify v1.12.1`；`github.com/cenkalti/backoff/v5 v5.0.3`；`github.com/google/go-cmp v0.7.0`。
  - `golang.org/x/crypto v0.58.0`；`golang.org/x/net v0.62.0`；`golang.org/x/sys v0.49.0`；`golang.org/x/sync v0.24.0`；`golang.org/x/text v0.43.0`；`software.sslmate.com/src/go-pkcs12 v0.7.4`。
- **说明**：本次审计未联网比对漏洞库，**不对上述依赖下“存在 CVE”的结论**；版本整体较新，但缺少 `govulncheck`/漏洞库定期扫描记录。
- **修复建议**：发布流水线增加 `govulncheck ./...` 与依赖版本基线登记；升级前复核 `x/crypto`、`x/net`、`lego`、`pkcs12` 的变更公告；vendor 与 `go.mod` 保持一致。
- **验证状态**：静态代码复核（版本来自本地 `go.sum`/`vendor`，证据文件基线段）。

## 3. 未发现问题的项（抽查结论）

- **硬编码私钥/口令/令牌**：非测试源码中未发现 PEM 私钥、默认口令或内嵌访问令牌（grep 记录见证据文件“static evidence”基线）。
- **调试后门/隐藏命令**：未发现调试环境开关、隐藏子命令或旁路执行入口；`IDLELEO_*` 环境变量均对应可辨识配置项。
- **路径穿越**：受管写入路径经 `host.Join` 校验；备份/Rill 解压条目与符号链接均有白名单与穿越拒绝（见 1.1）。
- **自更新事务**：管理器二进制更新具备锁、校验、备份、原子替换、健康检查与回滚；`internal/release` 与 `internal/change` 包测试在隔离环境全绿。
- **服务/站点覆盖**：Nginx 安装对既有整树先改名备份、失败回滚（`internal/nginx/install.go:288-322`）；fail2ban 配置写入前校验、reload 失败回滚（`internal/deploy/fail2ban.go:286-312, 750-780`）。

## 4. 验证执行记录摘要

- 命令与参数：`GOFLAGS="-buildvcs=false -mod=vendor" GOPROXY=off`；隔离命令：`unshare -rmun sh -c 'ip link set lo up; mount -t tmpfs tmpfs /tmp; ...'`。
- `go vet`（host/acme/release/backup/geodata/change/rill/componentupdate）：`vet-exit=0`。
- `go test -count=1` 隔离 namespace 内结果（原始输出见证据文件）：
  - `internal/host`、`internal/acme`、`internal/release`、`internal/backup`、`internal/geodata`、`internal/change`、`internal/rill`、`internal/componentupdate`：通过。
  - `internal/xraycfg`、`internal/schedule`、`internal/store`、`internal/clientprobe`、`internal/container`、`internal/doctor`、`internal/nginx`、`internal/deploy`：通过。
- 探针 `audit_probe/main.go`：`probe-exit=0`；实测 `ValidateXHTTPPath` 接受 `;{}#$%..` 等元字符，`ValidateGRPCServiceName` 拒绝 `;`；`ValidateManifestURL` 拒绝非环回 HTTP、内嵌凭据与非白名单 scheme；`ParseShareURI` 接受非 RFC4122 UUID。

## 5. 局限与未完成项

- 未在真实 root/systemd/nginx/xray 环境执行端到端验证；容器模式、真实服务重启、公网 ACME、Rill 真运行时等结论基于代码走读与隔离测试。
- 未联网比对 CVE/漏洞公告；SEC-24 仅记录版本与加固建议。
- 探针仅覆盖可离线复现的校验器行为；SEC-01/02/03/08/09/11/15/16/17/20/21/22/23 为静态复核结论，建议在具备受管测试环境后补充运行时复现。
- 本报告仅产出审计报告与同目录证据文件；未修改产品代码、配置或其他文档。
