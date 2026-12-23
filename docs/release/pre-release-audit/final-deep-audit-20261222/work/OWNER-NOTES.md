# 主代理独立发现（待修复/复核）

## OWN-01 [候选 P1] 自动分享 Host 使用链路本地/私网源地址，未做公网出口探测

- 证据（2026-12-23 vm 实测）：`curl -4 -fsSL https://ip.me` = `39.97.249.145`；`ip -4 route get 1.1.1.1` = `src 169.254.118.127`。
- 源码：`internal/nginx/localip.go:16-43` 返回路由源地址（只排除 loopback/unspecified，不排除 link-local/private）；`internal/deploy/deploy.go:372-387` 只调用 `nginx.LocalAddress`；`publicShareHost` (`deploy.go:1941-1966`) Reality/None 直接返回 `spec.LocalIP`。
- 基准：Bash `get_public_ip` (`install.sh:2173-2181`) 用 `curl -4 ip.me || ip.im` 获取公网出口 IP；`install_config_reality` (`install.sh:10011`) 写 `host: local_ip`（公网 IP）。
- 影响：默认 Reality 安装在 NAT/云主机上把私网或 `169.254.x.x` 写进安装元数据与分享链接，客户端无法连接；与 Bash 默认行为相比是用户可感知退化。
- 建议修复：分离“Nginx local-IP 403 guard 的本地接口地址”和“分享用公网地址”；当 local 地址为私网/link-local 时探测公网出口（HTTPS，超时，校验非私网），失败则回退 local 并 warning；补单测/实测。
- 状态：待子代理结果后修复。

## OWN-02 [候选 P1/P2] 手动 `update nginx` / 菜单 Nginx 更新未传入 tested_version，三层回滚在手动路径退化为两层

- 源码：`internal/cli/componentupdate.go:21-27` 构造 `componentupdate.Spec` 未设置 `TestedVersion`/`TestedManifestSource`，也无对应 flag；仅 `internal/schedule/schedule.go:636-637` 自动更新路径读取 `nginx.FetchVersions(...).NginxBuildTestedVersion`。
- `internal/componentupdate/update.go:578-618`：`TestedVersion` 为空时 layer2 直接 skipped，手工更新健康/重启失败只走 layer1→layer3 stop。
- 历史矩阵 `N02` 声明 Go 入口 `update component nginx` 具备三层回滚，但测试 `rollback_layers_test.go` 直接调用 `componentupdate.Apply` 并显式传 `TestedVersion`，未覆盖 CLI 实际构造；`componentupdate.go:52` 清除失败记录也只发生在手动更新成功时。
- 建议修复：手动 `update nginx`（含菜单路径）在未指定时从 versions metadata 读取 `nginx_build_tested_version`（支持 `--tested-version`/`--tested-manifest` 可选显式值，测试可注入 seam），将 TestedVersion 传入 Spec；增加 CLI 级回归测试证明手动失败会进入 layer2。
- 状态：待核验与修复。

## OWN-03 [流程/统计] 既有矩阵 `p1Open=0` 把 PARTIAL(已填修复提交) 当已关闭，且 183 行未纳入本轮独立考古新增项

- `docs/release/pre-release-audit/recompute_stats.py:29,48` 只按 `修复提交=="-"` 计 open；`T03` 为 P1/PARTIAL 且修复提交=41db2b30b，统计仍给 `p1Open=0`、`partialFixed=0`。
- 新交付目录需重新建立矩阵与统计脚本，明确区分“实现已修但外部端到端未验证(UNVERIFIED)”与“开放 P1”，不能以修复提交非空掩盖 PARTIAL/UNVERIFIED。
- 状态：待新矩阵统一处理。