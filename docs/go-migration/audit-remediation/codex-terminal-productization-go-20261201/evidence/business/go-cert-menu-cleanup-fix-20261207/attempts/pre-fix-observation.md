# 修复前安全中止记录 · 2026-12-07

复用了 Ubuntu `.223` 上一次性 Go 构建与 Docker/Pebble 夹具。Go 菜单安装后，实际 Reality 客户端基线通过；Pebble 真实访问 HTTP-01 challenge 并签发 `qa-orphan` 测试证书。清理 dry-run 把应保留的活动 cert/key 标为 in-use，但因为扫描不存在的可选 Nginx 配置树时触发 fail-closed，也把无引用的孤儿 pair 标为 keep。runner 的计划断言发现预期 delete 集合为空，返回 42 并在确认/应用前停止；没有文件被删除。

当时的临时日志在同一 `/tmp/idleleo-go-cert-menu-current-20261207` 工作目录被成功复跑覆盖，没有保留下来。基于这一保存缺口，本记录是执行者对运行观察的明确说明，不是带原始日志的独立证据。修复前后共享流程由最终报告描述，修复后全量 PTY/日志在本目录。
