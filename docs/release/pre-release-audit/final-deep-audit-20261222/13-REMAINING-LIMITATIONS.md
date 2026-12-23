# 13 — 残余边界与真实环境限制（2026-12-24 用户批准后）

## 1) 矩阵状态与已批准设计差异

- 矩阵 406 行：`FULL_EQUIVALENT 322` / `FULL_BETTER 16` / `INTENTIONAL_DIFFERENCE 68` / `PARTIAL 0`；`open_total=0`（P0–P3 均为 0；MISSING=0、UNVERIFIED=0）。
- 基线既有 66 项 `INTENTIONAL_DIFFERENCE` 保留原有批准状态；2026-12-24 用户明确批准新增 2 项（C-256、C-315），当前合计 68 项。
- 120 项目标行均已处置：`FULL_EQUIVALENT 117` + `FULL_BETTER 1`（C-304）+ 已批准 `INTENTIONAL_DIFFERENCE 2`（C-256、C-315），open=0。

### 2026-12-24 用户批准的设计差异（已批准，非开放项）

| C-ID | 级别 | Bash 行为 | Go 现有设计 | 批准依据 | 用户影响 | 处置 |
|---|---|---|---|---|---|---|
| C-256 | P3 | 下载、校验并执行 shell 发布包 | `internal/release/release.go:Apply` + `signature.go` 使用签名 JSON manifest 与二进制资产，原子替换并保留失败回滚 | 签名 manifest + 二进制为 Go 现有发布形态；具备签名、摘要、原子替换与失败回滚测试证据；不复刻 Bash shell 发布包属架构设计选择 | Go 更新通道与 Bash shell 发布包形态不同；依赖 shell 包路径的外部脚本需自行适配 | 2026-12-24 用户批准按 Go 现有设计作为 `INTENTIONAL_DIFFERENCE`；不改代码、不发布；如未来要求兼容另开后续 PR |
| C-315 | P3 | 将 `install_config.shell_version` 同步为实际 `install.sh` 版本 | 无 `shell_version` 字段，使用 `internal/store/metadata.go:InstallSnapshot`（EngineVersion/Port/Target 等）与 `internal/deploy/deploy.go:Install` 快照 | Go 安装/更新逻辑不依赖 shell_version；既有 metadata 安装快照由 `TestInstallMetadataSnapshot` 等测试覆盖；以快照替代字段同步属设计选择 | 依赖 `shell_version` 字段的外部脚本/迁移检查需读取 metadata 快照或自行适配 | 2026-12-24 用户批准按 Go 现有设计作为 `INTENTIONAL_DIFFERENCE`；不改代码、不新增兼容字段、不发布；如未来要求兼容另开后续 PR |

- 批准记录：`docs/release/pre-release-audit/15-P2-P3-FINAL-DISPOSITIONS.md`（2026-12-24 用户批准补充及 §3 第 3 项）。
- C-256、C-315 当前结果均为已批准 `INTENTIONAL_DIFFERENCE`，不计为开放项；本轮仅同步矩阵/文档/统计，不改代码、不发布。

## 2) 真实环境/外部验证边界（限制发布认证）

- 未在真实公网执行 ACME 入站签发/续期、真实公网 DNS/双栈与真实公网数据面验证；本轮以本地 CA、loopback 目标与隔离 VM 覆盖流程和错误路径。C-288 的 `net public` 公网回显端点逻辑通过本地 HTTP 测试 seam 覆盖，未在真实公网主机做多地域实测。
- 未在物理 arm64/VPS、多发行版矩阵与外部 Nginx 仓库签名环境实机验证；相关发行版/版本下限校验有单测/静态核对覆盖。
- OrbStack VM `audit-vm` 提供 root + systemd + 真实 xray/GeoData/Rill 管理二进制，但不等同于真实公网生产主机；不把隔离 VM 结果表述为公网实测。
- Rill 原生 bundle（含 DESTDIR static verify、候选守卫等）仍由外部 native bundle/管理二进制提供；Go 侧已验证 `rill verify-static` 调用 `verify-static <root>`、验证 manager/文件/暂存目录与失败路径，但外部 bundle 内部行为不在本仓库单测边界内。
- 硬件/平台限制：Docker 构建在 VM 静态契约与资产测试层面验证，未执行完整多架构容器发布流水线。

## 3) 发布约束

- 本轮未创建任何 Go tag/Release，未修改 main，未使用生产签名私钥；Bash v3.3.7 仍为默认入口。
- Go 通道仅允许 RC 预发布；正式稳定版仍保持 **NO-GO**，需另行完成真实公网/多环境发布认证与人工发布批准（C-256/C-315 已获批，不构成开放项）。
