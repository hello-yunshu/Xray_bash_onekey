# Xray 配置 Overlay 与配置事务契约（Go 管理器）

本文是 `idleleo` Go 管理器的用户覆盖层（overlay）与 `xray config` 家族的权威说明。所有命令都可以加 `--json` 获得机器可读报告；没有 `--json` 时输出 `key=value` 行。

## 文件位置与所有权

| 文件 | 作用 | 所有者 |
|---|---|---|
| `etc/idleleo/conf/xray/config.json` | Xray 实际加载的运行时配置 | 编译产物（managed）或操作者（manual） |
| `etc/idleleo/conf/xray/overlay.json` | 操作者手写的覆盖层，只包含允许的顶层键 | 操作者，管理器写入时权限固定 0600 |
| `etc/idleleo/conf/xray/manifest.json` | 上次成功编译的无密钥指纹记录 | 管理器 |
| `etc/idleleo/v1/metadata.json` | 管理器元数据；新增 `overlaySha256`、`configOwnership`、`lastRebaseline` | 管理器 |

- 受管（默认 `ownership=managed`）：`config.json` 由生成器 + overlay 编译得到；任何 `xray config edit`、`xray block apply/off` 和 `xray config apply` 都会先重建核心再编译 overlay，绝不静默丢失 overlay 内容。
- `ownership=manual`：操作者直接拥有 `config.json`。`status` 不再因指纹不一致报漂移；`xray config edit`、`xray block apply/off`、`xray config apply` 会拒绝并提示（退出码 2）。用 `xray config rebaseline --accept` 可显式回到 managed。

## Overlay 语法

允许的顶层键：`dns`、`routing`、`outbounds`、`inbounds`、`log`、`policy`、`observatory`、`burstObservatory`、`fakedns`、`reverse`、`metrics`、`browserForwarder`。

禁止的顶层键（专属命令管理）：`api`、`stats`、`transport`。

未知顶层键：原样透传进 `config.json`（面向 Xray 未来字段的向前兼容），并在报告的 `unknownKeys` 中列出。

合并规则：

1. `dns`：对象浅合并，overlay 的键覆盖核心同键。
2. `routing`：overlay 的 `rules` 插入到核心兜底 `direct` 规则（带 `inboundTag` 的 direct 规则）之前，位于流量阻断规则之后；`domainStrategy` 仅在未启用流量阻断时生效；其它 `routing` 键透传。
3. `outbounds`：追加到核心 outbounds 之后。
4. `inbounds`：追加到核心 inbounds 之后。每条必须：`tag` 非空且不冲突（不得使用 `VLESS-Reality-in`/`VLESS-ws-in`/`VLESS-gRPC-in`/`VLESS-xhttp-in`/`api` 或核心已有 tag）、`protocol` 非空、`port` 为 1–65535 且不与核心端口及保留端口 9403/9404/9443/9444 冲突、`listen` 显式声明且默认只允许回环地址（非回环需显式 `--allow-non-loopback`）。
5. 其它允许键（`log`、`policy`、`observatory`、`burstObservatory`、`fakedns`、`reverse`、`metrics`、`browserForwarder`）：对象浅合并，否则整体替换。
6. 约束：`outbounds[].tag` 必填且唯一，不得为 `direct`/`blocked` 或核心已有；`routing.rules` 每条必须指定 `outboundTag` 或 `balancerTag`；最后一条 overlay 规则不得是无条件 `blackhole`。

编译是确定性的：同一核心与同一 overlay 永远得到逐字节相同的 `config.json` 与 `compiledSha256`。

## 命令契约

### `idleleo capabilities --json`

返回：`schemaVersion`、`binary`、`version`、`commands[]`（`path`/`flags`/`mutating`/`supportsJson`/`supportsDryRun`）、`globalFlags`、`exitCodes`、`config`（真实路径、`ownership`、当前安装实际使用的 `reservedInboundTags`、`reservedOutboundTags`、`reservedPorts`）。只读，不要求 root。

### `idleleo xray config validate --file <overlay.json|-> [--allow-non-loopback]`

只读：磁盘零修改。先做结构与约束校验，写出临时候选文件跑真实 `xray -test`，随后删除临时文件。

退出码：`0` 通过；`2` schema/约束违规；`4` JSON 损坏；`6` 权限不足；`8` 候选被 `xray -test` 拒绝。JSON 报告：`schemaVersion`、`valid`、`errors[]`（`path`/`code`/`message`）、`warnings[]`、`checkedWith`（`xray -test` 或 `structural`）、`allowedKeys`。

### `idleleo xray config diff --file <overlay.json|-> [--allow-non-loopback]`

只读：比较当前 `config.json` 与候选 overlay 编译结果。报告：`oldSha256`、`newSha256`、`entries[]`（`path`/`op`=`add|remove|change`/`old`/`new`）、`changed[]`、`restart`、`disconnect`（是否触及受管入站端口/监听/stream）、`warnings[]`、`overlaySha256`、`unknownKeys[]`。

### `idleleo xray config apply (--file <overlay.json|-> | --from-overlay) [--dry-run] [--no-restart] [--no-probe] [--allow-non-loopback]`

`--from-overlay` 重新编译已存在的 `overlay.json`（升级或迁移后使用）。事务顺序：

1. 校验并编译候选；`--dry-run` 在此返回（`applied=false`、`dryRun=true`，磁盘零写入，不启动服务）。
2. 用真实 `xray -test` 校验临时候选；失败退出 8，磁盘零修改。
3. 备份旧 `config.json`/`overlay.json`/`manifest.json`/`metadata.json` 到 `etc/idleleo/backup/edit-<UTC 时间戳>/`（`backupDir`）。
4. 原子写入 `overlay.json`（0600）、`config.json`、`manifest.json`。
5. 需要时重启服务并复查 active（750ms 后再复查一次）。
6. Reality 系模式做握手探针；失败回滚全部文件并重启旧配置。
7. 写入 `metadata.runtimeSha256`/`overlaySha256`；清理过期备份。

报告：`applied`、`dryRun`、`oldSha256`、`newSha256`、`overlaySha256`、`backupDir`、`changed[]`、`serviceRestart`、`probe`、`warnings[]`、`failurePoint`（失败阶段）、`overlayPath`、`manifestPath`。

### `idleleo xray config rebaseline --accept [--reason TEXT] [--no-check]`

把当前 `config.json` 指纹接受为新基线（不重写配置字节），并切回 `ownership=managed`。要求 `--accept` 显式确认；存在 pending 事务日志时拒绝。默认先用 `xray -test` 与服务 active 检查（`--no-check` 跳过）。`managedDiff[]` 记录当前配置相对“核心+overlay 编译结果”的差异路径，并写入 `metadata.lastRebaseline`。

### `idleleo xray config overlay show --json`

只读展示当前 `overlay.json` 原文、`sha256`、`pending`（overlay 指纹是否与已应用指纹不一致）与 `manifest.json`。

### `status --json` 新增字段

`overlay`：`path`/`present`/`sha256`/`appliedSha256`/`pending`/`error`；`ownership`：`managed|manual`。警告新增 `overlay-invalid`、`overlay-pending-compile`。`custom-dns-present`/`custom-routing-present` 改为按 overlay 维度判定：没有 overlay 的受管安装不会再因为生成器自带 `dns`/`routing`/`outbounds` 报 custom。

## 退出码

`0` 成功、`2` 用法/schema 违规、`3` 未找到、`4` JSON 损坏、`6` 权限不足、`7` 锁定/冲突、`8` 校验器拒绝、`9` 服务错误、`10` 回滚失败。