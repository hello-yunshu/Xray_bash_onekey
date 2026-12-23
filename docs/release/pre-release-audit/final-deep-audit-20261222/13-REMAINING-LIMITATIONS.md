# 13 — 残余边界与真实环境限制（第八轮审计退回修正）

## 1) 矩阵状态与待用户批准设计差异

- 矩阵 406 行：`FULL_EQUIVALENT 322` / `FULL_BETTER 16` / `INTENTIONAL_DIFFERENCE 66` / `PARTIAL 2`；`open_total=2`（P3=2；MISSING=0、UNVERIFIED=0、P0/P1/P2=0）。
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保留原有批准状态；**本轮新增用户批准项：0**。不得再将全部差异项计为已批准。
- 120 项目标行中 118 项已关闭（FE 117 + FB 1），**2 项待用户批准保持开放**，不得宣称全部目标项关闭。

### 待用户批准设计差异清单（未批准，保持开放）

| C-ID | 级别 | Bash 行为 | Go 行为 | 差异理由 | 用户影响 | 建议处置 |
|---|---|---|---|---|---|---|
| C-256 | P3 | 下载、校验并执行 shell 发布包 | `internal/release/release.go:Apply` + `signature.go` 使用签名 JSON manifest 与二进制资产，原子替换并保留回滚 | Go 采用签名 manifest + 二进制发布形态，不复刻 Bash shell 发布包 | Go 更新通道与 Bash 发布包不同；自动化脚本若依赖 shell 包路径需另行适配 | 请用户明确批准该设计差异（转 `INTENTIONAL_DIFFERENCE`）或指定需要兼容的 shell 发布包边界 |
| C-315 | P3 | 将 `install_config.shell_version` 同步为实际 `install.sh` 版本 | 无 `shell_version` 字段，使用 `internal/store/metadata.go:InstallSnapshot`（EngineVersion/Port/Target 等）与 `internal/deploy/deploy.go:Install` 快照 | Go 以安装快照元数据替代 shell 版本字段同步 | 依赖 `shell_version` 字段的外部脚本/迁移检查无法直接读取；Go 更新逻辑不受影响 | 请用户明确批准该差异（转 `INTENTIONAL_DIFFERENCE`）或要求在 metadata 中增加兼容字段 |

- C-256、C-315 当前结果均为 `PARTIAL`，不是已批准的 `INTENTIONAL_DIFFERENCE`；在用户逐项批准前不得改为已批准、不得标为关闭。

## 2) 真实环境/外部验证边界（限制发布认证）

- 未在真实公网执行 ACME 入站签发/续期、真实公网 DNS/双栈与真实公网数据面验证；本轮以本地 CA、loopback 目标与隔离 VM 覆盖流程和错误路径。C-288 的 `net public` 公网回显端点逻辑通过本地 HTTP 测试 seam 覆盖，未在真实公网主机做多地域实测。
- 未在物理 arm64/VPS、多发行版矩阵与外部 Nginx 仓库签名环境实机验证；相关发行版/版本下限校验有单测/静态核对覆盖。
- OrbStack VM `audit-vm` 提供 root + systemd + 真实 xray/GeoData/Rill 管理二进制，但不等同于真实公网生产主机；不把隔离 VM 结果表述为公网实测。
- Rill 原生 bundle（含 DESTDIR static verify、候选守卫等）仍由外部 native bundle/管理二进制提供；Go 侧本轮已新增 `rill verify-static` 调用 `verify-static <root>`、验证 manager/文件/暂存目录与失败路径，但外部 bundle 内部行为不在本仓库单测边界内。
- 硬件/平台限制：Docker 构建在 VM 静态契约与资产测试层面验证，未执行完整多架构容器发布流水线。

## 3) 发布约束

- 本轮未创建任何 Go tag/Release，未修改 main，未使用生产签名私钥；Bash v3.3.7 仍为默认入口。
- Go 通道仅允许 RC 预发布；正式稳定版仍保持 **NO-GO**，需另行完成两项待批准设计差异确认、真实公网/多环境发布认证与人工发布批准。
