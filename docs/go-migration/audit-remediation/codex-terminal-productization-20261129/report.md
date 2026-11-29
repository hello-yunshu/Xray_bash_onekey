# Xray Go 终端产品化与验收报告

日期：2026-11-30
分支：`work/go-hardening-parity-20261119`
审计基线：`05293fdf27f861117dc5a31e15826954664386ee`
产品候选（本轮 PTY fresh build）：arm64/Linux，SHA-256 `e5bc3f680c2f2180f9ea7d7f8ce6043d087542eecff5f0a3766375ce9d7e095b`
结论：**NO_GO（菜单产品验收与整体发布资格均未通过）**。

## 本轮结果

本轮按最新五张“局部分层背景”正式参考图和 `SCREEN_SPEC.md` 继续实现 Go 菜单。增加了局部状态/操作卡片、受限分割线、80 列以上首页摘要成对压缩；修正了端口变更报告把 `noChanges:true + changed:[public-port]` 误判为无变化、用户结果页格式化错误，并增加用户事务结果留存与显式返回。Go 继续作为唯一管理核心；菜单只调用已有 Go CLI/事务入口。新参考图 SHA-256 与逐图校验见 `design-reference-layered/REFERENCE_INDEX.md`。

本轮任务包中的 `GOAL.md`、`SCREEN_SPEC.md`、`screens.json`、`preview.html`、README、历史契约、两份审计和独立 Go 探针源码/日志均已通读并归档到 `source-contracts/`。`preview.html` 仅按概念稿阅读并归档，未作为运行截图或验收证据。

最新候选在真实 Docker + systemd + Xray 安装态容器的 PTY 上采集了 6 语言 × 40/80/120 列 × 24/40 行，共 36 份首页；另有彩色首页、`NO_COLOR`、`TERM=dumb`、40 列 ASCII、用户列表、用户添加/移除确认与结果、维护页、公有入口端口预览/默认取消。用户变更使用隔离容器中的真实 systemd 管理器和 Xray 服务，并由实际核心完成事务。端口预览未声称公网连通成功，且未泄露分享 URI。

独立 QA 对前两版候选判定视觉未通过。第三轮 QA 按新参考图评审后仍判整体 NO_GO，并定位 120 列分隔线缺陷；主 Agent 修复 UTF-8 字节宽度误判，增加回归用例，以新二进制重跑全量 Go 验证、真实 Docker Phase02 和完整 PTY 矩阵。独立 QA 复核确认新候选 120 列分隔线显示宽度为 80，单点通过。整体仍缺首次部署、legacy、故障、relay、错误/部分结果、语言选择等真实页面证据与任务流程，不能据此将整个 18 屏契约判为通过。

## 验证摘要

- `go test -mod=vendor -count=1 ./...`：通过；在新增 120 列显示列回归后再次通过，见 `evidence/business/go-test-divider-fix.log`。
- 并行 E2E/race 占用下曾有一次 `TestNginxWorkerGenerationRequiresANewDirectChild` 的 1 秒时限失败；失败原始日志保留为 `evidence/business/go-test-parallel-contention-failure.log`。停止并发后 `go test -mod=vendor -count=1 ./...` 通过，最终日志为 `go-test-final.log`。
- `go vet -mod=vendor ./...`：通过。
- 受影响包 `go test -race`：通过；修复后 `internal/cli` 再次通过，见 `evidence/business/go-race-divider-fix.log`（`cmd/idleleo`、`internal/cli`、`internal/runtime`、`internal/change`、`internal/app`）。
- Python i18n tests：33 项通过；workflow 安全检查通过；Go catalog check：198 条有效。
- 首次 i18n 测试未设置 Go wrapper PATH，12 项 Go fmt-helper 用例因找不到 Go 而失败；保留在 `evidence/business/i18n-tests-no-go-path-first-attempt.log`。加入 wrapper PATH 后 33 项全过，后一次日志为 `evidence/business/i18n-tests-final.log`，该环境失败已明确 supersede。
- Go CLI + recover 二进制构建：通过；最新 PTY 产品构建 hash 见上，双构建 SHA 在 `evidence/business/builds-final.sha256`。
- Docker Phase 02：最新源构建二进制与真实 Xray、Nginx HTTPS/2 origin、systemd/Reality 客户端路径，42/42 通过，日志在 `evidence/business/phase02-divider-fix-real-docker.log`。修复 120 列分隔线后的最新二进制 PTY 用户变更也已实际提交并恢复到原用户数。
- Phase 04 证据仍有 1 个已知失败：证书域缺失的 fixture 期望 degraded，但产品返回 failed 并给出修复提示。该语义没有被人为改成通过；本轮没有改证书核心，故复用并保留原失败记录在 `evidence/business/phase04-known-failure.log`。
- 业务/PTY evidence 隐私扫描：184 个文件通过；未发现个人仓库绝对路径、代理分享 URI、UUID 字面量或私钥标记。设计参考图片单独保存，不计作运行证据。
- `git diff --check`、Phase 02 Bash 脚本语法检查通过。第三轮 QA 发现 120 列分隔线按 UTF-8 字节长度误判；已改为终端显示列宽判断，增加 40/80/120 列回归，最新真实 PTY 实测分隔线显示宽度 80。最新 Go catalog 检查为 198 条有效。

## 未通过的门禁与边界

1. 独立 QA 对最新 divider 代码变更的单点复核通过，但整体视觉判定仍为 NO_GO；用户尚未对最终视觉签收。联系表是实际 ANSI PTY 字节的终端单元格重建，不是物理终端照片；字体/宽字符差异如实记录在 `visual-review.md`。
2. 18 个屏幕契约中 7 个没有真实运行页面证据，另有多个屏幕仅部分覆盖，见 `visual-review.md` 与 `menu-coverage.json`。
3. 用户增删已有留存的 `COMMITTED`/失败事务状态、目标与明确返回键；仍未形成参考图所要求的完整校验详情、可执行下一步及独立错误/部分完成/取消结果屏，其他任务仍以追加式菜单输出为主。
4. 公有端口操作改的是配置/分享元数据；没有完成新旧入口、代理转发与客户端请求的真实数据面/失败回滚矩阵。核心回报的 `COMMITTED` 仅能表示提交，UI明确显示尚未验证连通性。
5. 未对固定 Bash 版本逐任务进行独立产品体验对照；Bash 包装 Go 的路径不冒充独立 Bash 基线。
6. 多种高风险任务（安装/迁移激活、relay 写操作、UUID 轮换、Guard/防火墙/Fail2ban/TCP 写操作、更新 apply 等）缺少安全任务契约或可信输入，不以猜测补齐写向导。
7. 未实测 RTL 终端 shaping、Windows Terminal、手机 SSH、独立 VM、公网 ACME、生产 VPS；按任务书边界不接触生产环境。
8. Phase 04 上述证书 fixture 失败仍打开；OPS 总账、当前分支新 SHA CI 和正式产品批准状态必须另行对账，不能由本报告伪造。

因此本候选可以作为**有真实 Docker 业务证据的继续开发候选**，不能称作已验收 Docker 开发候选或可发布版本。没有合并主线、tag、release 或操作生产 VPS。
