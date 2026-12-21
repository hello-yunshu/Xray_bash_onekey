# 10 — 性能基准（Go vs Bash）

> 原始数据：`evidence/perf.json`（完整命令、轮次、每轮墙钟/CPU/RSS/输出哈希）与 `evidence/perf-summary.txt`。
> 方法：Python `os.wait4` 获取每次子进程 wall、user/sys CPU、`ru_maxrss`；先 warmup 再计轮次；记录中位数与 p95；PTY 菜单在同一 80×24 终端、去 ANSI 后统计首字节与最后字节时间。脚本 `/tmp/perf_audit.py` 在隔离沙箱/临时目录运行，无网络、无生产主机改动。
> 主机：Linux 6.18.5 容器 5 vCPU；最终二进制 `1760e37b…`（提交 `17453135c`）；Xray-core v26.11.9 仅用于配置对比。**`strace`/`/usr/bin/time`/`perf` 未安装**，因此子进程 fork/exec 计数、系统调用级剖析无法测量（不估算、不伪造）。

## 1. 启动与帮助（Go vs Bash）

| 场景 | 命令 | 轮次/warmup | 中位 wall | p95 | 中位 RSS |
|---|---|---:|---:|---:|---:|
| Go 版本 | `/tmp/idleleo-fix --version` | 20 / 3 | 26.0 ms | 27.5 ms | 14.7 MB |
| Go 顶层帮助（zh） | `idleleo --root <root> --lang zh --help` | 20 / 3 | 25.5 ms | 29.5 ms | 14.6 MB |
| Bash main 帮助 | `bash install.sh --help`（main `4b69b607c`） | 12 / 2 | 106.2 ms | 112.5 ms | 12.1 MB |
| Bash v3.3.6 帮助 | `bash install.sh --help`（tag v3.3.6） | 12 / 2 | 93.2 ms | 99.1 ms | 12.1 MB |

- 说明：Bash `--help` 走 Phase 0 提前分发（无网络/无 root/无包管理）；Go `--help` 加载 i18n 输出 984 B。Go 启动+帮助约为 Bash 的 1/4–1/3 墙钟时间，RSS 略高约 2.5 MB。

## 2. 菜单渲染（PTY 80×24，zh/en）

| 场景 | 轮次 | 首字节 | 渲染完成（最后字节） | 输出字节/行数 |
|---|---:|---:|---:|---:|
| Go 主菜单 zh | 5 | 27.4 ms | 27.5 ms | 593 B / 15 行 |
| Go 主菜单 en | 3 | 29.9 ms | 30.0 ms | 594 B / 15 行 |
| Bash main 菜单 zh（`_TEST_MODE=1 source install.sh; menu`） | 4 | 56.3 ms | 648.3 ms | 2632 B / 29 行 |
| Bash v3.3.6 菜单 zh（同上） | 4 | 54.1 ms | 638.1 ms | 2632 B / 29 行 |

- 说明：Bash 菜单通过 `_TEST_MODE=1` 加载真实 `install.sh` 函数后调用 `menu()`（避免生产入口的 apt/systemd 副作用）；生产启动还会执行 OS 检测、完整性/网络检查，因此这里只代表“加载+渲染菜单”阶段，Bash 可能更高。Go 数值包含进程启动+i18n+渲染。输出字节不同（Go 菜单更紧凑），不做逐字节视觉等价比较。

## 3. 配置生成（Go；Bash 不可比）

| 场景 | 轮次/warmup | 中位 wall | p95 | 中位 RSS | 输出 |
|---|---:|---:|---:|---:|---|
| `xray generate --mode reality --transport ws+xhttp` | 20 / 3 | 12.8 ms | 14.3 ms | 10.9 MB | 1437 B JSON stdout；SHA256 见 `perf.json` |
| `xray generate --mode tls --transport ws+xhttp` | 20 / 3 | 12.8 ms | 18.7 ms | 10.9 MB | 4015 B JSON stdout |
| 生成配置产物 | — | — | — | — | reality `r.json`、tls `t.json` SHA256 记录于 `perf.json` `generate_outputs` |

- Bash 配置生成需要完整宿主机安装状态（模板、路径、端口、证书、服务变量），在无 systemd/nginx 的容器内无法可重复、无副作用运行；`tests/go-parity` F02 的 Bash 提取函数基线用于字段对照而非性能。按“不可比”处理，不估算 Bash 生成耗时。

## 4. 规模测试（1 / 10 / 50 / 200 / 1000 用户；1 / 10 / 50 / 200 备份文件）

### 4.1 `xray user list --json`

| 用户数 | 轮次 | 中位 wall | p95 | 中位 RSS |
|---:|---:|---:|---:|---:|
| 1 | 12 | 13.6 ms | 14.5 ms | 11.4 MB |
| 10 | 12 | 12.5 ms | 13.6 ms | 11.5 MB |
| 50 | 12 | 13.6 ms | 20.4 ms | 11.5 MB |
| 200 | 12 | 14.4 ms | 16.3 ms | 11.3 MB |
| 1000 | 8 | 17.0 ms | 23.6 ms | 13.1 MB |

### 4.2 `xray share --inbound 0 --host example.com --public-security tls --json`

| 用户数 | 轮次 | 中位 wall | p95 | 中位 RSS |
|---:|---:|---:|---:|---:|
| 1 | 12 | 12.2 ms | 12.6 ms | 11.4 MB |
| 10 | 12 | 13.0 ms | 13.8 ms | 11.4 MB |
| 50 | 12 | 13.7 ms | 16.7 ms | 11.5 MB |
| 200 | 12 | 13.9 ms | 16.3 ms | 11.3 MB |
| 1000 | 8 | 14.7 ms | 20.2 ms | 11.3 MB |

### 4.3 `backup create --json`（额外状态文件 1/10/50/200）

| 额外文件数 | 轮次 | 中位 wall | p95 | 中位 RSS | 归档大小 |
|---:|---:|---:|---:|---:|---:|
| 1 | 10 | 16.7 ms | 30.2 ms | 11.4 MB | 1798 B |
| 10 | 10 | 18.8 ms | 21.7 ms | 11.6 MB | 2414 B |
| 50 | 10 | 25.4 ms | 30.8 ms | 12.2 MB | 4924 B |
| 200 | 10 | 50.3 ms | 63.1 ms | 14.4 MB | 13889 B |

- 规模结论：1→1000 用户时 `user list`/`share` 墙钟从 ~13 ms 到 ~15–17 ms（近常数，主要成本为进程启动/JSON 解析），RSS 最高 13.1 MB；备份 1→200 文件从 ~17 ms 到 ~50 ms，线性可控。
- Bash 对应用户/分享/备份规模测试未运行（依赖宿主 jq/状态，且无安全非破坏入口）；标 N/A。

## 5. 失败回滚性能与数据安全

| 场景 | 轮次 | 结果 |
|---|---:|---|
| `xray user add --validator /bin/false`（强制校验失败→回滚） | 10 | rc 始终 8；中位 wall 36.4 ms，p95 38.8 ms，RSS 中位 ~11–15 MB；配置 SHA 前后一致（`config_unchanged=true`） |

- 结论：失败回滚在 ~40 ms 内完成且无半写配置；测试仅在沙箱 root，未做真实 systemd reload 失败/断电场景（见 13）。

## 6. 未测量项与解释

- 子进程/线程/系统调用计数：缺 `strace`/`perf`/`time`，无法统计；源码静态观察：Go `generate`/`user list`/`share` 为单进程纯 Go 解析/生成（不调用外部 jq/openssl），Bash 依赖 jq/openssl/curl/awk 等多子进程——但这属于静态判断，未以计数器证明。
- Go `xray install` 全流程/`backup restore` 全量恢复/ACME 签发/nginx reload 性能未测（需真实服务/公网，环境不具备）。
- 不伪造基准：以上所有数字来自 `evidence/perf.json`；无数据项明确标 N/A。
