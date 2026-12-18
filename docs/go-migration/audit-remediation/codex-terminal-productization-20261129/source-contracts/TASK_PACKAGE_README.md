# Codex Goal 任务包 · 2026-11-29

1. 阅读 `GOAL.md`（唯一执行主契约）。
2. 阅读 `design/SCREEN_SPEC.md`，浏览器打开 `design/preview.html` 查看 18 个终端设计样例；`screens.json` 为相同参考的机器可读版本。均不是实机截图。
3. `audit/` 为第七轮审计、之前多语言审计及隔离 Go 探针源码和日志。
4. `contracts/previous-goal.md` 为上一轮契约，保留业务与安全边界。

允许 Codex 主 agent 自主使用可用子 agent 并行工作，按 GOAL.md 的范围、共享文件 ownership 和验收方式执行。若环境不支持子 agent，不影响串行执行。
