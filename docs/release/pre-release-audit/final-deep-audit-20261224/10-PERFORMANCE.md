# 10 — 性能与资源消耗

本轮定位为发布前正确性/安全审计；已补齐最终制品数据与同机 Go 启动耗时采样，但未完成 Bash 与 Go 的端到端安装/配置生成/状态查询四类对照，不编造百分比。

## 1. 已实测数据（最终制品 CANDIDATE_COMMIT `c1f76783f817581d439bc4c2b35e58788dcba9c2`）

> 证据提交（EVIDENCE_COMMIT，E）：包含本文档与全部最终证据的提交（分支 `fix/final-deep-audit-20261224-measured-rework` 的 HEAD，`git rev-parse HEAD`；E 只改文档与证据）。
> 下表 final-build / perf / tests 数据均在 F 上重跑；真实环境（`.223`/`.87`/arm64）已改用 F 上的新证据（`-c1f7678`，arm64 PARTIAL），旧 `-3047` 仅作历史基线。

| 指标 | 实测值 | 来源 |
|---|---:|---|
| Go 制品（linux-amd64） | 16,990,368 B；SHA256 `0e6b3755f6d3db155d7e7184af1e407847f10bde34dcbfe1a8dff5a5c722a96c` | `closure-evidence/measured-rework-20261224/final-build/manifest.json`（构建目录在仓库外：`final-build-c1f76783f/`，未入库） |
| Go 制品（linux-arm64，交叉编译） | 15,401,120 B；SHA256 `7773450f238bfe832f94307b92cae35224e715e3b3508e9f3b0b833fce5ed60c` | 同上 |
| recover（amd64 / arm64） | 6,082,720 / 5,767,328 B；SHA256 `f9e74c2b1f3f6e2295feb2aa94f9929f51974fd86837446180db46d785e77d90` / `7bceb93fee538553c601941878ef9ccc8999c219bd40c70f3631f381f980fd9b` | 同上 |
| 构建 | Go 1.27.4，vendor 离线、CGO_ENABLED=0、双架构，`sourceCommit=c1f76783f817581d439bc4c2b35e58788dcba9c2`，`version=0.3.0-rc.3-measured-rework-20261226` | `closure-evidence/measured-rework-20261224/final-build/build.log` |
| Go `--version` 启动（20 次） | 中位 19.68 ms，均值 20.50 ms，范围 17.45–27.43 ms（20 次均 rc=0，共享宿主负载下） | `closure-evidence/measured-rework-20261224/perf-startup.log`（绑定最终制品 SHA256 `0e6b3755f6d3db155…` 与 candidate_commit `c1f76783f817581d439bc4c2b35e58788dcba9c2`，生成于 2026-12-25T18:43:45Z） |
| 共享宿主回归 | `go test ./... -count=1` 全包通过（`unshare -Urn` 私有网络命名空间内注入非 loopback IPv4，验证 `netcfg`）；155/155 定向测试通过 | `closure-evidence/measured-rework-20261224/gates/go-test-all.log`、`tests_summary.json` |
| 静态门禁 | `gofmt -l cmd internal` 空；`go vet ./...` 通过 | `closure-evidence/measured-rework-20261224/gates/gofmt.log`、`go-vet.log` |
| 真实环境耗时/资源 | **F 上重跑**：`.223` F01–F28/L0/real-root 全通过；`.87` GATE-02 六步全 rc=0；arm64 QEMU PARTIAL（纯 TCG，`systemctl daemon-reload` 52.7–79.8s，真实 root restore 30s service apply 超时） | `closure-evidence/real-systemd-223-c1f7678/`、`gate02-vm87-c1f7678/`、`arm64-qemu-87-c1f7678/` |

## 2. 未完成项（真实限制）

- Bash v3.3.7 安装器无 `--version` 参数（实测 rc=1），不能在不对宿主产生安装/菜单副作用的前提下安全跑同口径启动基准。
- 同机型、同负载下的安装耗时、配置生成、状态查询、内存占用对照未执行；需要隔离 VM 并分别安装 Bash v3.3.7 与 Go 制品后测量。
- `.223` / `.87` / arm64 门禁未在 CANDIDATE_COMMIT F 上重跑（环境阻断），因此其耗时/资源数据不属于 F。

## 3. 结论

性能对比仍为**部分实测/外部未验证**：最终制品与 Go 启动基线已有数据；完整 Bash/Go 端到端性能对照未运行，不计入产品等价/更优结论；正式生产发布前建议在隔离 VM 补齐。
