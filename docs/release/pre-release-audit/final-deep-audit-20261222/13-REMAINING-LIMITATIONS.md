# 13 — 剩余边界、未修项与真实环境缺口

## 1) 独立对等矩阵仍有严格口径下的开放项

C 矩阵（406 行）是修复前 50a277cbb 的独立映射基线：FULL_EQUIVALENT 193、FULL_BETTER 15、PARTIAL 128、MISSING 3、INTENTIONAL_DIFFERENCE 66、UNVERIFIED 1；开放 132 行（P0 0 / P1 4 / P2 59 / P3 69）。其中 4 个 P1（OWN-01、OWN-02 相关 3 行与公网 IP）本轮已修复，但矩阵未重写；须在最终候选提交上重新分类/复测后再对外宣称“完全对等”。128 个 PARTIAL 中许多是“仅静态/只读核对或真机未演练”，不等于已确认缺陷，但不能计为通过。

## 2) 未修/延后的产品与运维项

- B-R2：调度自动更新 layer2 仍取默认 tested 版本源（自定义渠道不一致，P2）。
- 依赖安装/包管理器助手（MISSING，A-391/392）；Go 管理器不运行 apt/yum/apk。
- 全量卸载一键入口弱化；systemd 开机自启 enable/disable 未暴露。（注：C 报告称“自动更新未接管 Xray/Nginx”经源码核实不成立，`schedule.go:580-680` 实际更新 Xray/Nginx，不列为本轮缺口。）
- 伪装站点 nmap 能力探测弱化；部分隐藏命令/缺参默认视图/发现性 P2/P3。
- Rill 仍依赖外部 bundle bash 脚本，服务残留与缺陷传导边界未完全收敛。
- F-02/F-03/F-05/F-06（子进程环境、脱敏、metadata 权限、下载/子进程看门狗）；G-02..G-05（language --help、ASCII 帮助、非 root status 区分、未知按键文案）。
- I-03 Dockerfile 缺发布 ldflags/recover；I-04 Docker 构建未验 Nginx manifest 签名；I-05 bridge-asset 无独立签名；I-08 acme.sh 未 pin；I-09 日志未入 logrotate。
- H 测试基础设施：ledger 证据未绑定 commit/二进制 SHA、弱断言扫描、audit-verify 仅旧分支自动触发、证据缺失仅 warn。

## 3) 环境/真实测试边界

- 无真实 xray 二进制：未验证实际代理通信与引擎配置加载 schema。
- 无真实公网 ACME 签发/续期；公网出口探测以 ip.me 实测与单测覆盖，未多地域/双栈。
- 无真实 root/systemd/容器；sudo/root 路径与真机夹具未在候选上重跑。
- stock nginx 1.18 不支持 quic/http2 on/stream；捆绑 nginx 目标环境待复核。
- rc.2 制品与 main/候选 HEAD 已有 17 提交/41 文件漂移，不能把 rc.2 产物当作本轮修复后的二进制。


## 第二轮剩余边界（候选提交 46e44cb4934b）

- 未完成/限制：G-04（非 root 真实根 status 权限与未安装区分，涉及 store/app，仍开放）；D-02/D-03 仅完成 xraycfg 能力探测/兼容渲染，deploy 消费侧未接；全量卸载为顶层 `uninstall`→既有受管卸载流（默认保留 Nginx/Xray 配置，`--purge` 清受管状态），未做真实 root 全量清理验证；依赖助手新增 `deps check/install`，但本机包管理器安装未实跑。
- 仍无法本地验证：真实公网 ACME 签发、真实 systemd PID1 启停、真实 root/VPS/arm64、Docker 构建（无 daemon）、qrencode 渲染、gRPC/XHTTP 客户端中继、nginx QUIC/HTTP3；虚拟环境已跑通 Reality+WS 真实中继与 nginx 1.18 http/stream 配置/中继。
- 受保护 CI 全量证据链需在冻结提交 46e44cb4934b 上重跑；历史证据与 rc.2 制品仍不可复用。


## 第三轮后剩余边界（最终候选 `6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62`）

- G-04 与 D-02/D-03 已关闭。剩余 `qrencode` 真实二维码渲染（本机无二进制/vendor 无纯 Go QR）、真实 systemd PID1（PID1 为 dumb-init，nspawn/pid 命名空间不可用）、真实公网 ACME、真实 VPS/物理 arm64、Docker daemon 构建、nginx HTTP/3 QUIC 真实 UDP 握手（curl 无 h3）、托管 nginx 运行期能力探测、编辑/CLI 重渲染路径的 stream 闸门未覆盖。
- 受保护 CI（release gate/六类 audit-verify/F01–F28 真机）仍需在干净 checkout 的 `6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62` 上重跑；本地仓库含审计产物导致 git status 慢/脏树，不适用严格门禁。


## 第四轮后剩余边界（最终候选 `58a6b01fbedf5c6622a74038adde600e22f9c57c`，二进制 `89cf76c0f3f8f8717318c725ebd5d4bd9ae368a98af80470b342de32a762f234`）

- 已在虚拟环境补齐：qrencode 真实渲染、真实 systemd PID1 启停（F01/F21）、`deps install` 真实 apt、nginx mainline 1.31.11 真实 HTTP/3 握手（aioquic `HTTP/3 status: 302`）、Dockerfile `gobuild` 阶段容器构建、F01–F28 在干净候选上重跑（26/28）。
- 仍受限/未完成：
  - F21 仅因 VM 公网可达、`https://ip.im` 返回 HTTP 403 导致分享 host 告警（1 项子断言）；其余全部通过；预览容器无外网/不同出口 IP 下预期无此告警，需在 CI 预览镜像确认。
  - F22 Bash 基线对比需预编译 zig 管理器 `rill-xray-agent-manage`（VM/仓库/现有镜像均无，且无 zig 工具链），Go 侧 64 项通过；环境边界。
  - Docker 完整运行时镜像构建：`docker build --target gobuild` 通过；完整构建在 `debian:bookworm` apt 源反复超时后取消，未完成。
  - 受保护 GitHub Actions 调度/runner/artifact 上传/分支保护、生产签名 secret 与真实签名发布链路。
  - 真实公网 ACME、真实 VPS、物理 arm64、多发行版（Debian/Ubuntu/CentOS）；真实 systemd 环境下的全部跨发行版组合。
  - 118 PARTIAL、1 MISSING、1 UNVERIFIED 中仍需真机/真实数据面验证的条目。


---

# 第五轮 P2/P3 返工记录（2026-12-23，审计分支）

- 基线恢复提交：`d18f3daaa5cd673a2c7e14300142fbe4d1debdf8`（常规提交，从 `c3b24bdb8` 恢复 `04`/`parity-matrix`/`05`/`stats`；未 force-push）
- i18n 修复提交：`6cb17db55`、`3a1ee9834`（补齐新诊断 allowlist、8 条 usage catalog 六语言条目与 `usageMessageKeys`）
- **最终候选（product_commit）：`c68165865837b17f4a6e9bed92b0299d0f9eb5d2`**
- 候选二进制（Linux arm64，`go build -trimpath -o /tmp/idleleo-p2p3-r5 ./cmd/idleleo`，`go version -m` mod 版本含 `c68165865837`）SHA256：`11a9fb4ca8d0728bc24f2ab27f590b882600af08aedc4c4e025a86510f539755`
- 本轮关闭 **66 / 120** 项（均有独立源码位置、测试名、命令与断言并在 Linux audit-vm 实跑 PASS）；**54 项仍开放**（P2=26、P3=28：PARTIAL 52 / MISSING 1 / UNVERIFIED 1），未宣称全部完成。
- 最终结论：**未完成 / NO-GO**（未满足 120 项全部关闭、独立审核 120 PASS、干净候选 L0 与 F01–F28 重跑）；Bash v3.3.7 仍为默认入口，未改 main、未打 tag、未发 Release。


## 第五轮后剩余边界（候选 `c68165865837b17f4a6e9bed92b0299d0f9eb5d2`）

- 仍开放 54 项 P2/P3（P2=26、P3=28），主要是 Rill 外部安装/脚本语义、Nginx/全量卸载、Dockerfile/fake-systemctl、自动更新、版本检查/端口监听/PID/公网探测、日志轮转自动部署、systemd 服务用户/能力、acme.sh 委托、维护入口与 tls-direct 持久化等，未在本轮补齐真实实现或独立验证。
- 全量 `go test ./internal/... ./cmd/...` 尚未在干净受保护 Linux 环境全绿；当前失败为 macOS/audit-vm 环境差异（ELF 夹具、root/组权限、预装 xray、bridge 权限夹具），未标记为通过。
- L0（83/83）与 F01–F28 未在本轮新候选上重跑；旧 `work/VM4/` 证据绑定 `58a6b01f`，不可复用。
- 独立审核子 Agent 未启用；真实公网 ACME/VPS/多发行版边界仍在。
