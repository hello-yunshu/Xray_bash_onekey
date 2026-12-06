# Phase H · d036074 最新候选实机矩阵

- 产品源码：`d036074b1c8bb1cbc500ef106c32b3848cf7a140`（Ubuntu 独立 detached worktree）。
- `idleleo` SHA-256：`d0aa6bfd86c76c155644b7c43e6dffe7891abc78325c02e3c7a57b5d80ad58a7`。
- 运行环境：Ubuntu `.223` 的一次性 `idleleo-e2e:24.04` privileged 容器；Xray `26.11.9`。容器由 `run_phase_h.sh` 创建并在退出时清理。
- 真实业务操作：菜单安装 Xray；服务 active；SOCKS 客户端访问外网返回 HTTP `301`、167 字节；确认新增用户实际落入运行配置；占用 7000 的真实 listener 触发运行时端口失败后，配置仍为 443、旧客户端仍返回 HTTP `301`；之后将端口切换到 8443，Xray 在新端口 active，新客户端再次返回 HTTP `301`、167 字节。
- 页面采集：Phase H 原始批次有 37 个 PTY 帧；包括六语/宽度/颜色模式变体，内部实际运行断言 `PASS=48 FAIL=0`，当批次 37 帧背景像素检查 0 失败。独立 QA 对照契约 ID 后发现两处文件名语义不对应（Add user 输入帧和用户取消帧），因此另用相同候选真实补拍输入/确认/提交结果/用户取消 4 帧。修正后 18 屏 crosswalk 映射 17 张 d036 实际画面 + 1 张 c074 影响分析复用；另有多张非契约变体画面。根目录 `pty/` 中先前错标的三组帧现改名 `supplemental-*`，不再作为 canonical screen 证据。
- 校正后的用户输入、确认、提交结果及取消四帧也由对应 PTY 流还原为 PNG；补充 PNG 背景检查 5 帧、0 失败（包括同一次容器安装基线帧）。添加用户取消前后 `/etc/idleleo/conf/xray/config.json` SHA-256 一致；新用户确认提交后实际存在于 Xray 配置。
- 原始运行及像素检查日志：`logs/inside.log`、`logs/png-backgrounds.log`；结构化摘要 `summary.json`；实际画面在 `pty/`。真实链接输出 `share.json` 已只保留占位符字段，连接 URI、UUID、配置文本均不入库。
- 屏幕语义修正证据位于 `corrected/`。语言选择页的原始 PTY 没有改动；`pty/language-80x24.png` 已用支持拉丁、CJK、韩文及波斯语的字体 fallback 重绘，以校验语言名称字形。它是重建图，不是显示器照片，也不证明原终端的双向文本布局；原始 PTY 与 `render.txt` 仍用于核对程序输出。
- 本轮没有更改产品代码；完整 Go 1.27.4 构建、Go test/vet/race 与六语目录/工具测试日志见同候选的 `terminal-result-shortcuts-20261207/`。

重跑入口：复用仓库中的 `evidence/business/terminal-round2-20261203/run_phase_h.sh`、`phase_h_inside.sh`、`phase-h/pty_capture.py`、`pty_render.py` 和 `png_cell_check.py`。在 Ubuntu `.223` 先把 `EVID` 指向本次独立输出目录，再设 `PHASE_BIN` 为 `/home/ubuntu/xray-go-work/goal-final-d036074/out/idleleo` 执行 runner。脚本内所有系统变更都在一次性容器内。
