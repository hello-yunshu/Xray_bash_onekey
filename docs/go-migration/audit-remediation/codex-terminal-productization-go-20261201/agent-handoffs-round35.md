# Round35 子 Agent 与主流程记录

## 底层参数入口只读审计

- Agent：`审计底层参数输入入口`，search 只读。
- 报告 8 项，其中 5 项集中在 `menuChangePort` 的 validator/service 输入。
- 主流程复核：全仓没有可达的 `"change-port"` 路由声明，该函数当前不可达；`backup-verify`、`cert-issue` 的通用分支也被前置 typed maintenance task 接管。服务启停实际选择 Xray/Nginx。
- 处理：不删除仍可能被历史/测试引用的死代码，不把不可达分支虚报为“普通用户仍需填写底层路径”的现行缺陷。后续可单独清理死分支。

## Round35 交互改动独立复核

- Agent：`复核Round35交互改动`，general-purpose 只读，恢复会话 `c9cda5d3-970a-423e-aa65-f6d422146ebb`。
- 结论：无 P0/P1；P2 为取消页多读一行、面包屑/校验闭包可能捕获旧 cfg。
- 主流程处理：保留取消页等待明确返回的行为；本轮新输入页使用 live config，后续探针入口也刷新语言配置。旧安装闭包的剩余风险记录为定向回归范围，不宣称所有语言切换路径均已穷尽。

## 真实探针安全与证据语义复核

- Agent：`复核Round35探针改动`，general-purpose 只读。
- 首轮结论：无 P0；两项 P1：
  1. Xray stderr 原样进入 Detail/JSON，可能泄漏 UUID、私钥等；截断不等于脱敏。
  2. 非法 origin、配置准备失败或进程 Start 失败仍标 `REAL_CLIENT_PASS`，菜单会误称“已尝试”。
  另有 P2：探针输入页切换语言后，外层 cfg 未及时刷新。
- 主流程修复：`RedactDiagnostic`、UUID/私钥/`pbk`/`sid` canary、mutex bounded log、`ErrNotStarted`、doctor `NOT_RUN` 映射、六语消息和语言刷新。
- 第二次只读复审：确认原 P1 基本关闭，但发现 relay `ProbeForward` 的 origin/拨号失败仍有同类误分类。
- 主流程补齐 relay `ErrNotStarted`、独立消息/Cause 和回归。
- 第三次短复审：确认 relay P1 已关闭，未见余留 P0/P1。
- 边界：审查 Agent 未运行真实 Xray E2E；真实客户端结果由主流程在一次性 Docker/systemd 容器执行。审查通过不等于整体 Goal 或 18 屏验收通过。

## 主流程执行

1. 核对远程 `c8a817525` 与本地分支，只同步明确修改文件，未覆盖大量未跟踪历史证据。
2. 完成备份取消页、安装输入页和 doctor 稳定消息扩展，提交 `e81d4a332`；`gofmt` 修正为 `c8a817525`，两个提交均已推送。
3. 定位本地 origin 探测失败根因：VLESS/Reality 会话已认证并进入 direct，Xray `freedom finalrule` 阻断回环/私网目标；没有关闭安全规则。
4. 在一次性测试容器中临时仅放行 `127.0.0.1:18080`，真实客户端获得 HTTP 200、31 字节和 marker；每次恢复配置并核对 SHA。
5. 从菜单增加 D→3 真实探测入口，完成 URL/marker 局部校验、取消、结果页、全部检查/再次探测/返回和六语 evidence 文案。
6. 修复 `bytes.Buffer` 与 exec stderr copier 的真实 race；全量 race 通过。
7. 采集中发现遗留 PTY 菜单进程耗尽容器 fork/线程，精确清理测试菜单 PID；Xray 和其他容器未作为清理目标。首次 full test 的 Nginx 1 秒时序失败、单测重跑和全仓复跑均保留日志。
8. 最终产品提交 `fecb70a2b499d060d3bb813c76d9a9e9f21ab328`，候选 SHA-256 `1538cb8c…`，已推送授权分支。证据提交与产品提交分离并使用 `[skip ci]`。

## 未授权事项

任何 Agent 均未被授权合并 main、打 tag、正式发布、操作生产 VPS、自行降低门禁或宣布整体 Goal 完成。owner 视觉签收、完整 18 屏独立验收和正式 OPS 重签仍未取得。
