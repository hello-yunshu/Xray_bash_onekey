# Xray 配置 Overlay 与配置事务契约（Go 管理器）

本文是 `idleleo` Go 管理器的用户覆盖层（overlay）与 `xray config` 家族的权威说明。所有命令都可以加 `--json` 获得机器可读报告；没有 `--json` 时输出 `key=value` 行。

## 文件位置与所有权

| 文件 | 作用 | 所有者 |
|---|---|---|
| `etc/idleleo/conf/xray/config.json` | Xray 实际加载的运行时配置 | 编译产物（managed）或操作者（manual） |
| `etc/idleleo/conf/xray/overlay.json` | 操作者手写的覆盖层，只包含允许的顶层键 | 操作者，管理器写入时权限固定 0600 |
| `etc/idleleo/conf/xray/manifest.json` | 上次成功编译的无密钥指纹记录 | 管理器 |
| `etc/idleleo/v1/metadata.json` | 管理器元数据；新增 `overlaySha256`、`configOwnership`、`lastRebaseline` | 管理器 |

- 受管（默认 `ownership=managed`）：`config.json` 由生成器 + overlay 编译得到；任何 `xray config edit`、`xray block apply/off` 和 `xray config apply` 都会先重建核心再编译 overlay，绝不静默丢失 overlay 内容。编辑重编译时沿用操作者已批准的 overlay，不因 overlay 里已有的非回环 `listen` 再次拒绝（批准动作仍是 apply 时的 `--allow-non-loopback`）。
- `ownership=manual`：操作者直接拥有 `config.json`。`status` 不再因指纹不一致报漂移，但**所有会改写 `config.json` 的管理器命令**（`xray config apply`、`xray config edit`、`xray block apply/off`、`change set-inbound-port`、`xray api enable`、`xray user add/remove/email/uuid`、`stats enable/disable/repair-listen` 等经 app 变更事务的命令）一律以退出码 `2` 拒绝，`config.json`/metadata 字节不变。仍允许：所有只读命令（`status`、`capabilities`、`validate`、`diff`、`overlay show`）与所有 `--dry-run` 预览。回到 managed 的唯一入口是 `xray config rebaseline --accept --yes`。

## Overlay 语法

允许的顶层键：`dns`、`routing`、`outbounds`、`inbounds`、`log`、`policy`、`observatory`、`burstObservatory`、`fakedns`、`reverse`、`metrics`、`browserForwarder`。

禁止的顶层键（专属命令管理）：`api`、`stats`、`transport`。

未知顶层键：原样透传进 `config.json`（面向 Xray 未来字段的向前兼容），并在报告的 `unknownKeys` 中列出。

合并规则：

1. `dns`：对象浅合并，overlay 的键覆盖核心同键。
2. `routing`：overlay 的 `rules` 插入到核心兜底 `direct` 规则（带 `inboundTag` 的 direct 规则）之前，位于流量阻断规则之后；`domainStrategy` 仅在未启用流量阻断时生效；其它 `routing` 键透传。
3. `outbounds`：追加到核心 outbounds 之后。
4. `inbounds`：追加到核心 inbounds 之后。每条必须：`tag` 非空且不冲突（不得使用受管核心 tag —— 当前安装实际生成的 `VLESS-Reality-in`/`VLESS-ws-in`/`VLESS-gRPC-in`/`VLESS-xhttp-in` 与 `api` —— 或核心已有 tag）、`protocol` 非空、`port` 为 1–65535 且不与核心端口及保留端口 9403/9404/9443/9444 冲突、`listen` 显式声明且默认只允许回环地址（非回环需显式 `--allow-non-loopback`）。
5. 其它允许键（`log`、`policy`、`observatory`、`burstObservatory`、`fakedns`、`reverse`、`metrics`、`browserForwarder`）：对象浅合并，否则整体替换。
6. 模式边界：本 overlay 契约只覆盖管理型 Xray 配置。`relay`（存在 `etc/idleleo/conf/nginx/relay-stream.conf`）与 `tls-direct`（无 `00-xray.conf` 前置代理的 TLS 直连入站）不适用，`validate`/`diff`/`apply`/`rebaseline` 先于读取/加锁返回退出码 `12`，错误信息写明该模式不支持 overlay，且零写盘。
7. 约束：`outbounds[].tag` 必填且唯一，不得为 `direct`/`blocked` 或核心已有；`routing.rules` 每条必须指定 `outboundTag` 或 `balancerTag`；最后一条 overlay 规则不得是无条件 `blackhole`。

编译是确定性的：同一核心与同一 overlay 永远得到逐字节相同的 `config.json` 与 `compiledSha256`。

## 命令契约

### `idleleo capabilities --json`

只读，不要求 root、不写盘，在未安装的 root 上也能回答。返回字段：

- `schemaVersion`（1）
- `binary`：`{"name":"idleleo","version":"<版本>"}`
- `commands[]`：`path`、`flags[]`（`{"name":"<flag 名，不含 -- 前缀>","type":"bool|value"}`，按 name 排序且去重）、`mutating`、`supportsJson`、`supportsDryRun`。`help`/`version` 保留在列表中，`flags` 为空且 `supportsJson=false`。
- `globalFlags[]`：`root`(value)、`lang`(value)、`json`(bool)。
- `exitCodes`：`map[string]string`，13 项：`0 ok`、`1 error`、`2 usage-or-unconfirmed`、`3 not-found`、`4 corrupt`、`5 schema-too-new`、`6 permission`、`7 conflict-drift-or-managed-violation`、`8 validation-failed`、`9 service-failed`、`10 recovery-failed`、`12 unsupported`、`13 io-error`。
- `config`：`configPath`、`overlayPath`、`manifestPath`、`metadataPath`（按当前 `--root`（默认 `/`）解析后的实际绝对路径；默认 root 下为 `/etc/idleleo/...`，传 `--root /tmp/x` 时随该 root 解析）、`ownership`（`managed|manual`）、`allowedKeys`、`forbiddenKeys`、`reservedInboundTags`、`reservedOutboundTags`、`reservedPorts`、`mergeRules`（`routing.rules=append-before-fallback`、`outbounds=append`、`inbounds=append`、`dns=shallow-merge`）、`overlaySchemaVersion`。
- `reservedInboundTags`/`reservedPorts` 只来自受管核心：读取当前 `config.json` 的 inbounds 后减去 `overlay.json` 中声明的用户 inbound tag/端口，并始终含 `api`；无配置时回退规范列表（`VLESS-Reality-in`、`VLESS-ws-in`、`VLESS-gRPC-in`、`VLESS-xhttp-in`、`api`）与保留端口 `9403/9404/9443/9444`。已应用的 overlay 用户项不会变成保留名。

### `idleleo xray config validate --file <overlay.json|-> [--allow-non-loopback]`

只读：磁盘零修改。先做结构与约束校验，写出临时候选文件跑真实 `xray -test`，随后删除临时文件。

退出码：`0` 通过；`2` schema/约束违规；`4` JSON 损坏；`6` 权限不足；`8` 候选被 `xray -test` 拒绝，或 Xray 二进制缺失/不可执行而无法运行 `xray -test`（fail-closed）；`12` relay / tls-direct 模式不支持。JSON 报告：`schemaVersion`、`valid`、`errors[]`（`path`/`code`/`message`）、`warnings[]`、`checkedWith`（`xray -test`；二进制缺失时为 `unavailable`）、`allowedKeys`。二进制缺失时 `valid=false`、`errors` 含 `code=xray-binary-missing`，绝不把结构化通过报告为 `valid=true`。

### `idleleo xray config diff --file <overlay.json|-> [--allow-non-loopback]`

只读：比较当前 `config.json` 与候选 overlay 编译结果。报告：`oldSha256`、`newSha256`、`entries[]`（`path`/`op`=`add|remove|change`/`old`/`new`）、`changed[]`、`restart`、`disconnect`（是否触及受管入站端口/监听/stream）、`warnings[]`、`overlaySha256`、`unknownKeys[]`。

### `idleleo xray config apply (--file <overlay.json|-> | --from-overlay) --yes [--dry-run] [--no-restart] [--no-probe] [--allow-non-loopback]`

`--yes` 是真实提交的必填确认：非 `--dry-run` 时缺失即在读取任何文件、加锁、写盘之前以退出码 `2` 拒绝；`--dry-run` 是只读预览，不要求 `--yes`。`--from-overlay` 重新编译已存在的 `overlay.json`（升级或迁移后使用）。事务顺序：

1. 预检模式（relay/tls-direct → 退出码 `12`）、native 安装与 manual ownership（退出码 `2`），均在加锁与写盘前完成；校验并编译候选；`--dry-run` 在此返回（`applied=false`、`dryRun=true`，磁盘零写入，不启动服务）。
2. 取得更新锁后先检查 pending 事务日志：存在 `PREPARED` 记录时在同一把锁内调用 `change.RecoverLocked` 收敛（成功则继续并在 `warnings` 追加 `recovered pending journal`）；无法收敛（journal 损坏或 target 缺失）→ 退出码 `10`，`config.json` 不变、不堆积新事务。
3. 用真实 `xray -test` 校验临时候选；失败退出 8，磁盘零修改。
4. 备份旧 `config.json`/`overlay.json`/`manifest.json`/`metadata.json` 到 `etc/idleleo/backup/edit-<UTC 时间戳>/`（`backupDir`，同秒冲突自动加 `-2` 后缀）；`manifest.json` 是上一份编译清单的原样字节，说明信息写入独立的 `apply.json`（含 `rollbackTip`）。
5. 原子写入 `overlay.json`（0600）、`config.json`、`manifest.json`。
6. 需要时重启服务并复查 active（750ms 后再复查一次）。
7. Reality 系模式做握手探针；失败回滚全部文件并重启旧配置。
8. 写入 `metadata.runtimeSha256`/`overlaySha256`；清理过期备份。
9. 回滚本身失败时 CLI 退出码为 `10`（即使原因本身是校验失败等低码），并提示按 `backupDir` 手动恢复；回滚成功保持原因本身的退出码。

报告：`applied`、`dryRun`、`oldSha256`、`newSha256`、`overlaySha256`、`backupDir`、`changed[]`、`serviceRestart`、`probe`、`warnings[]`、`failurePoint`（失败阶段）、`overlayPath`、`manifestPath`。

### `idleleo xray config rebaseline --accept --yes [--reason TEXT] [--no-check]`

把当前 `config.json` 指纹接受为新基线（不重写配置字节），并切回 `ownership=managed`。`--accept` 与 `--yes` 均必填，缺一即退出码 `2`；存在 pending 事务日志时拒绝（退出码 `7`）；relay/tls-direct 模式退出码 `12` 且零写盘。默认先用 `xray -test` 与服务 active 检查（`--no-check` 跳过）。`managedDiff[]` 记录当前配置相对“核心+overlay 编译结果”的差异路径，并写入 `metadata.lastRebaseline`。

### `idleleo xray config overlay show --json`

只读展示当前 `overlay.json` 原文、`sha256`、`pending` 与 `manifest.json`。`overlay.json` 存在但 JSON 损坏时仍以退出码 `0` 输出**合法 JSON**：`present=true`、不内嵌非法原文（`overlay` 省略）、`sha256` 为空、`pending=true`、`warnings` 含 `overlay-invalid: ...`；修复文件并重新 `apply` 后恢复。合法 overlay 的 `pending` 表示其 `sha256` 与 `metadata.overlaySha256` 不一致（`metadata.overlaySha256` 为空也算 `true`）。

### `status --json` 新增字段

`overlay`：`path`/`present`/`sha256`/`appliedSha256`/`pending`/`error`；`ownership`：`managed|manual`。警告新增 `overlay-invalid`、`overlay-pending-compile`。`custom-dns-present`/`custom-routing-present` 改为按 overlay 维度判定：没有 overlay 的受管安装不会再因为生成器自带 `dns`/`routing`/`outbounds` 报 custom。

## 退出码

完整码表见 `capabilities --json` 的 `exitCodes`：`0` 成功、`1` 一般错误、`2` 用法/schema 违规或缺少确认、`3` 未找到、`4` JSON 损坏、`5` schema 过新、`6` 权限不足、`7` 锁定/冲突/漂移/manual 冲突、`8` 校验器拒绝或校验器不可用、`9` 服务错误、`10` 回滚/恢复失败、`12` 当前模式不支持、`13` IO 错误。所有顶层命令 `--help` 与 `help` 输出都列出 `capabilities` 与 `xray config validate|diff|apply|rebaseline|overlay show`。