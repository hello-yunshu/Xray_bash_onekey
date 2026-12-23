# 01 — 基线与环境

- 审计日期：2026-12-22 / 2026-12-23（Asia/Shanghai）
- 仓库：`Xray_bash_onekey`，审计分支：`audit/final-deep-audit-20261223`
- 审计起点 `main`：`50a277cbb4a10ba5f1359d65e9439b02073cfa6a`
- 第一轮修复提交：`3d047cffe6cf`（`fix(audit): close final deep audit P1/P2 findings`）
- 第二轮修复提交：`46e44cb4934bcd271992d560bc462214a725c35c`
- **第三轮最终候选提交（审计分支 HEAD）：`6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62`**（`fix(audit): close G-04 status permission and wire nginx capability rendering`）
- 第三轮提交：`6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62`，二进制 SHA256 `50326796a67adc13454106a7aec67485c818da49524c1373a3e778512f11386d`
- **第四轮最终候选提交（审计分支 HEAD）：`58a6b01fbedf5c6622a74038adde600e22f9c57c`**（`7433f3cc124df209731ed428bdc240813b6f29cf` 运行期 nginx 探测/重渲染 stream 闸门/i18n 门禁修复/默认语义，`58a6b01fbedf5c6622a74038adde600e22f9c57c` deps `dbus-daemon` 探测修复）
- 第四轮最终二进制 SHA256（Linux arm64，`go build -trimpath -o idleleo ./cmd/idleleo`，`vcs.revision=58a6b01fbedf5c6622a74038adde600e22f9c57c`）：`89cf76c0f3f8f8717318c725ebd5d4bd9ae368a98af80470b342de32a762f234`
- Bash 稳定入口：v3.3.7 = `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`
- 最新 Go 预发布：`go-v0.3.0-rc.2` = `cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35`
- rc.2 之后 `main` 已有 17 个提交 / 41 个文件差异；**rc.2 发布制品不含这些修复**。本轮所有产品修复均留在审计分支工作树/提交，未改 main、未打新 tag、未发布、未推送。
- 既有 `docs/release/pre-release-audit/01–19`、旧 `evidence/` 与旧 `recompute_stats.py` 全部只读，未被覆盖。

## 约束

1. Go 通道仅允许 RC 预发布；严禁正式 Go tag/Release。
2. Bash v3.3.7 继续为默认入口。
3. 不修改远程 API bridge 清单，不使用生产签名私钥。
4. N11/R11 维持已批准 `INTENTIONAL_DIFFERENCE`，不重开。
5. 不将静态核对/单测写成真机实测。

## 环境与证据

- 环境与哈希快照：`evidence/environment-and-hashes.txt`
- 本轮最终本地回归：`evidence/local-regression-20261223.txt`
- 各专项原始证据：`work/<ROLE>/evidence/`

## 基线事实

- Bash v3.3.7 与 main 的 `install.sh` 及 12 个 runtime 脚本字节一致；main 的非核心差异集中在 Dockerfile、compose、Go 发布构建与 CI。
- Go 源码：168 个非测试 Go 文件 / 68,978 行；161 个测试文件；30 个业务包；3 个入口（`idleleo`、`idleleo-recover`、`parity-adapter`）。
