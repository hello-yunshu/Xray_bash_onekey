# 06 性能与资源采样（同机 arm64：Go vs Bash v3.3.7）

## 1. 方法与环境

- **VM-b**（Ubuntu 24.04.5 arm64，cgroup 4 vCPU/4 GiB，OrbStack 原生）：先全新安装 Bash `v3.3.7`（入口 `/usr/bin/idleleo -> /etc/idleleo/install.sh`，端口 14431，Xray 26.10.31），在同一主机对 Go arm64 制品（`idleleo-linux-arm64`，SHA256 `e6fcec62…de1d`）与 Bash 只读命令各预热 2 次、采样 20 次（中位/最小/最大/均值/标准差），每个命令另用独立子进程（`RUSAGE_CHILDREN`）采样 5 次峰值 RSS。脚本与结果：`evidence/scripts/perf_sample.py`、`evidence/vm-b/perf/perf.json`。
- **VM-c**（2 vCPU/2 GiB，全新 Ubuntu 24.04.5 arm64）用于 Go 管理态下的 `status --json` 20 次采样（预热 2 次取 18 次）与全新 Go `xray install` 计时：`evidence/vm-c/perf-go-status.json`、`perf_status.py`、`install-result.txt`。
- 环境变量统一 `LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8`；stdout/stderr 重定向到管道/丢弃，排除终端渲染差异；仅执行只读命令。采样时 VM-b 尚未 takeover，Go 命令在 Bash 管理态上运行（`status`/`stats` 返回 rc=3，属非 Go 管理态的正常非零路径，仍计入启动/查询耗时）。

## 2. 只读命令耗时与 RSS（VM-b，20 次）

| 用例 | 命令 | rc | 中位 ms | 最小–最大 ms | 均值 ± 标准差 ms | 峰值 RSS 中位（5 次） |
|---|---|---:|---:|---:|---:|---:|
| Go 版本 | `idleleo-linux-arm64 --lang en --version` | 0 | **7.090** | 6.642–11.217 | 7.632 ± 1.179 | 16,616 KiB（≈16.2 MiB） |
| Go 帮助 | `idleleo-linux-arm64 --lang en --help` | 0 | **6.125** | 5.907–7.711 | 6.331 ± 0.527 | 16,728 KiB |
| Go status（Bash 管理态） | `idleleo-linux-arm64 --lang en --json status` | 3 | **6.166** | 5.848–7.466 | 6.450 ± 0.562 | 17,096 KiB |
| Go stats（Bash 管理态） | `idleleo-linux-arm64 --lang en --json stats` | 3 | **6.142** | 5.951–7.257 | 6.403 ± 0.487 | 16,948 KiB |
| Bash 帮助 | `/usr/bin/idleleo --help` | 0 | **36.676** | 36.326–38.363 | 36.783 ± 0.447 | 13,396 KiB（≈13.1 MiB） |
| Bash stats | `/usr/bin/idleleo --stats --json` | 2 | **23.500** | 见 perf.json | 见 perf.json | 13,208 KiB |

补充（VM-c，Go 管理态的 `--lang en --json status`，18 次有效）：rc 全 0，中位 **6.272 ms**，最小 4.981、最大 10.008，均值 6.757 ± 1.498 ms，stdout 619 B。

- Go 只读命令启动普遍在 **6–7 ms**（VM-b 与 VM-c 一致）；Bash `--help` 中位 **36.7 ms**，约为 Go 的 5–6 倍；Bash `--stats --json` 因未开启流量统计直接 rc=2 退出约 23.5 ms。
- Bash `v3.3.7` **不支持 `--version`**：传入后会进入交互安装流程（等待输入/菜单），不会输出 Go 式版本串，因此没有同口径 `--version` 数据；历史 `10-PERFORMANCE.md` 已说明该限制，本轮实验再次确认。
- 峰值 RSS：Go CLI 约 **16.2–16.7 MiB**，Bash 脚本（bash+外部命令）约 **13.0–13.1 MiB**；Go 常驻内存高约 3–4 MiB，但 Go 侧还有独立的 5.5 MiB `idleleo-recover-linux-arm64`（仅救援时使用）。
- 制品大小：`idleleo-linux-arm64` 15,597,728 B；`idleleo-recover-linux-arm64` 5,767,328 B；Bash `install.sh` 769,337 B（但 Bash 依赖系统 bash/curl/jq/nginx/xray 等外部组件）。

## 3. 安装耗时（不同 VM，仅作量级参考）

| 方式 | 环境与条件 | 实测 wall time | 说明 |
|---|---|---:|---|
| Bash v3.3.7 `--install-reality` | 全新 VM-b（4 vCPU/4 GiB），经公网下载并交互回答 14 项（Reality、端口 14431、域名等），脚本内部下载 Xray 26.10.31 及依赖；nginx 另外 apt 安装（约 15 s 级，未并入该计时） | **92,280 ms（92.3 s）** | `evidence/vm-b/bash-install-result.txt`；rc=0，安装后 `xray=active`、14431 监听 |
| Go `xray install --mode reality --domain example.com --port 8443 --listen 127.0.0.1 --binary /opt/xray/xray` | 全新 VM-c（2 vCPU/2 GiB）；Xray 26.11.9 21 MB 二进制预先本地推送，无需网络下载；无交互 | **626 ms** | `evidence/vm-c/install-result.txt`、`xray-install.json`；rc=0，`validatorExit=0`，`serviceActive=active`，配置 `root:xray 640` |

**口径限制（不要直接当作同条件提速倍数）**：两侧环境不完全对等——Bash 计时包含公网下载 Xray/依赖、交互回答与脚本安装步骤，且 nginx 用 apt 另装；Go 计时使用预先推送的本地 Xray 二进制且未安装 nginx/证书。它说明在“Xray 二进制已就位”的自动化场景下 Go 安装为亚秒级，而 Bash 交互安装接近 1.5 分钟量级；不能外推为任意网络/机器比例。

## 4. 结论

- 同机同条件只读操作下，Go 版启动/查询明显快于 Bash（6–7 ms vs 36.7 ms 量级），内存代价约多 3–4 MiB。
- 旧 `.87` 的 Go `--version` 中位 19.68 ms 与本轮 7.09 ms 的差异来自宿主负载/硬件不同（Apple M5 原生 vs 共享宿主），只作环境对照，不作为代码性能回归结论。
- 本轮补齐了历史 `10-PERFORMANCE.md` 缺失的 Bash/Go 同机对照采样；但采样为一次性小样本（20 次），未做多次重启/负载扰动统计，也不含公网真实业务吞吐测试（该类测试不属于本审计范围）。