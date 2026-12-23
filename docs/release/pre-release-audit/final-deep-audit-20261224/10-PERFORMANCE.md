# 10 — 性能与资源消耗

本轮定位为发布前正确性/安全审计，没有完成同机型、同负载下 Bash 与 Go 的端到端吞吐/安装耗时/内存占用对照；不编造百分比。

## 1. 已实测的客观数据

| 指标 | 实测值 | 来源 |
|---|---:|---|
| Go 最终产物（linux-amd64） | 16,896,160 B；sha256 `7746953f…60f30` | `work/final-build/manifest.json` |
| Go 最终产物（linux-arm64，交叉编译） | 15,335,584 B；sha256 `800ed822…a60` | 同上 |
| recover 工具（amd64 / arm64） | 6,082,720 / 5,767,328 B | 同上 |
| 构建 | Go 1.27.4，vendor 离线、CGO_ENABLED=0、双架构构建；全量构建约数分钟量级（2 vCPU 云主机） | `work/evidence/final-build.log` |
| 本轮关键回归 | `go test ./internal/cli ./internal/schedule ./internal/componentupdate`：约 46–50 s（以实际日志为准） | `work/evidence/final-gates-8f51.log` |
| 静态/扫描 | `go vet ./...` rc=0；`gofmt -l` 空；i18n 扫描 186 源 | 同上 |

## 2. 结构性与风险提示

- Go 方案为单一静态二进制（无 shell 子进程依赖执行核心配置），省去 Bash 多次 fork/外部 sed/jq 类调用；这部分只作静态推断，未以基准计时证明。
- 启动时调用 `nginx -t`/reload、xray 服务/systemd 与网络探测的耗时与宿主相关，未做对比。
- `xraycfg`/`deploy` 在生成配置时探测宿主端口；共享宿主端口被占用时会退化/失败，这属于环境耦合与正确性问题（见 11 号测试真实性），不等同于吞吐性能。

## 3. 结论

- 性能结论：**UNVERIFIED**。未发现明显性能退化证据，但缺少可信实测，不纳入通过依据；不影响当前 RC 正确性结论，正式发布前建议在同一 VM 上与 Bash v3.3.7 做安装/菜单启动/配置生成/状态查询四类基准并绑定提交与资源配额。