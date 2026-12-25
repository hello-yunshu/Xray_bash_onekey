# 10 — 性能与资源消耗

本轮定位为发布前正确性/安全审计；已补齐最终制品数据与同机 Go 启动耗时采样，但未完成 Bash 与 Go 的端到端安装/配置生成/状态查询四类对照，不编造百分比。

## 1. 已实测数据（最终制品 RELEASE_COMMIT `3047db05d`）

| 指标 | 实测值 | 来源 |
|---|---:|---|
| Go 制品（linux-amd64） | 16,990,368 B；SHA256 `2bfb6ad8cce4c6861a1acab2e49b03fc9388d9948cd420fa1429940c5b3aaef0` | `closure-evidence/measured-rework-20261224/final-build/manifest.json`（构建目录 `work/final-build-rework-20261225/`，未入库） |
| Go 制品（linux-arm64，交叉编译） | 15,401,120 B；SHA256 `6934cdac4f3e3075197fdee2deec950b2648743a3a973f25aaaec42e9588bf37` | 同上 |
| recover（amd64 / arm64） | 6,082,720 / 5,767,328 B；SHA256 `d7203f5b3b4170a5a4fc8f647aa762e805cd411ff7bb9280798c0a221046d2ac` / `9ca337379228c63e0b7afec300324c3dfabc8a4d354a3eb3fc1efa62d7a3cb61` | 同上 |
| 构建 | Go 1.27.4，vendor 离线、CGO_ENABLED=0、双架构，`sourceCommit=3047db05d73320edc38f1852d74ed1f41563ead3`，`version=0.3.0-rc.3-measured-rework-20261225` | `closure-evidence/measured-rework-20261224/final-build/build.log` |
| Go `--version` 启动（20 次） | 中位 46.85 ms，均值 46.75 ms，范围 41.11–51.37 ms（20 次均 rc=0，共享宿主负载下；历史基线同机为 14.25 ms） | `closure-evidence/measured-rework-20261224/perf-startup.log`（绑定最终制品 SHA256 `2bfb6ad8cce4c686…` 与 release_commit `3047db05d`，生成于 2026-12-25T14:17:19Z） |
| 共享宿主回归 | `go test ./... -count=1` 全包通过（`unshare -Urn` 私有网络命名空间内注入非 loopback IPv4，验证 `netcfg`）；155/155 定向测试通过 | `closure-evidence/measured-rework-20261224/gates/go-test-all.log`、`tests_summary.json` |
| 静态门禁 | `gofmt -l cmd internal` 空；`go vet ./...` 通过 | `closure-evidence/measured-rework-20261224/gates/gofmt.log`、`go-vet.log` |
| 真实环境耗时/资源 | `.223` 真实 systemd 主机完成 F01–F28/L0/real-root；`.87` KVM VM 完成 GATE-02 全链路；arm64 QEMU 真实二进制功能验收通过（纯 TCG，未做性能对比） | `closure-evidence/real-systemd-223-3047/`、`gate02-vm87-3047/`、`arm64-qemu-87-3047/` |

## 2. 未完成项（真实限制）

- Bash v3.3.7 安装器无 `--version` 参数（实测 rc=1），不能在不对宿主产生安装/菜单副作用的前提下安全跑同口径启动基准。
- 同机型、同负载下的安装耗时、配置生成、状态查询、内存占用对照未执行；需要隔离 VM 并分别安装 Bash v3.3.7 与 Go 制品后测量。

## 3. 结论

性能对比仍为**部分实测/外部未验证**：最终制品与 Go 启动基线已有数据；完整 Bash/Go 端到端性能对照未运行，不计入产品等价/更优结论；正式生产发布前建议在隔离 VM 补齐。
