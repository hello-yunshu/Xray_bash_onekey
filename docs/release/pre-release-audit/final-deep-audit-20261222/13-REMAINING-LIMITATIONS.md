# 13 — 残余边界与真实环境限制（最终）

## 1) 矩阵关闭状态

- 矩阵 406 行：FULL_EQUIVALENT 315 / FULL_BETTER 15 / INTENTIONAL_DIFFERENCE 76；open_total=0（PARTIAL/MISSING/UNVERIFIED 均为 0，P0–P3 开放项均为 0）。
- 76 项 `INTENTIONAL_DIFFERENCE` 为已批准的设计边界/平台差异（含 R11 类环境变量/沙箱模型、N11、Go 单二进制发布形态、无 shell_version、公网回显探测改为本地枚举等），不是未完成项；逐项理由与实际行为见矩阵对应行。

## 2) 真实环境/外部验证边界（不影响本轮本地收口结论，但限制发布认证）

- 未在真实公网执行 ACME 入站签发/续期、真实公网 DNS/双栈与真实公网数据面验证；本轮以本地 CA、loopback 目标与隔离 VM 覆盖流程和错误路径。
- 未在物理 arm64/VPS、多发行版矩阵与外部 Nginx 仓库签名环境实机验证；相关发行版/版本下限校验有单测/静态核对覆盖。
- OrbStack VM 提供 root + systemd + 真实 xray/GeoData/Rill 管理二进制，但不等同于真实公网生产主机；不把隔离 VM 结果表述为公网实测。
- Rill 原生 bundle（含 DESTDIR static verify、候选守卫等）仍由外部 native bundle/管理二进制提供；Go 侧已验证验签、解包、参数转发、rooted 路径与失败路径，外部 bundle 内部行为不在本仓库单测边界内。
- 硬件/平台限制：Docker 构建在 VM 静态契约与资产测试层面验证，未执行完整多架构容器发布流水线。

## 3) 发布约束

- 本轮未创建任何 Go tag/Release，未修改 main，未使用生产签名私钥；Bash v3.3.7 仍为默认入口。
- Go 通道仅允许 RC 预发布；正式稳定版仍保持 NO-GO，需另行完成真实公网/多环境发布认证与人工发布批准。
