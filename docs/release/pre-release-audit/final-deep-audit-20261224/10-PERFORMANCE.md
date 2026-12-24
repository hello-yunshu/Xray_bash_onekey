# 10 — 性能与资源消耗

本轮仍定位为发布前正确性/安全审计；已补齐同机 Go 启动耗时采样与最终制品数据，但未完成 Bash 与 Go 的端到端安装/配置生成/状态查询四类对照，不编造百分比。

## 1. 已实测数据（实测覆盖返工最终制品 `427025bc9`）

| 指标 | 实测值 | 来源 |
|---|---:|---|
| Go 制品（linux-amd64） | 16,990,368 B；SHA256 `3b621490a28331f6cfb1c265584be050f657f9f53e3e06b77b7214397796be80` | `closure-evidence/measured-rework-20261224/final-build/manifest.json`（构建目录 `work/final-build-rework-20261224/`） |
| Go 制品（linux-arm64，交叉编译） | 15,401,120 B；SHA256 `638215313c0a86dc28bf31ea6c2c3453416dfb829d16d9ba5e7d3bfff64ca135` | 同上 |
| recover（amd64 / arm64） | 6,082,720 / 5,767,328 B；SHA256 `26304d22…` / `e3f2469f…` | 同上 |
| 构建 | Go 1.27.4，vendor 离线、CGO_ENABLED=0、双架构，`sourceCommit=427025bc9de928e8dbfc4969c16a9bad9cd06367` | `closure-evidence/measured-rework-20261224/final-build/build.log` |
| Go `--version` 启动（20 次） | 中位 29.05 ms，均值 29.19 ms，范围 27.45–34.98 ms（20 次均 rc=0） | `closure-evidence/measured-rework-20261224/perf-startup.log`（绑定最终制品 SHA256 与 product_commit） |
| 共享宿主回归 | `go test ./... -count=1` 全包通过；端口夹具已改为临时端口/可注入 listener | `closure-evidence/measured-rework-20261224/gates/go-test-all.log` |
| 静态门禁 | `gofmt -l cmd internal` 空；`go vet ./...` 通过 | `closure-evidence/measured-rework-20261224/gates/gofmt.log`、`go-vet.log` |

## 2. 未完成项（真实限制）

- Bash v3.3.7 安装器无 `--version` 参数（实测 rc=1），不能在不对宿主产生安装/菜单副作用的前提下安全跑同口径启动基准。
- 同机型、同负载下的安装耗时、配置生成、状态查询、内存占用对照未执行；需要隔离 VM 并分别安装 Bash v3.3.7 与 Go 制品后测量。
- Go 单二进制省去多次外部 fork 属静态推断，不作为性能通过依据。

## 3. 结论

性能对比仍为**部分实测/外部未验证**：最终制品与 Go 启动基线已有数据；完整 Bash/Go 端到端性能对照未运行，不计入产品等价/更优结论，也不阻断当前正确性收口，但正式生产发布前应在隔离 VM 补齐。