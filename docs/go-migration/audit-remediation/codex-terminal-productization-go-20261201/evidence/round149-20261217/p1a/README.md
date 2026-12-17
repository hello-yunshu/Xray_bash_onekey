# P1-A 输入、确认、取消与非交互负例

- 候选：`/tmp/idleleo-r149`，SHA-256 `4a6b3c5810fa4749d1b15ed10e444b11aadb1a143c4f0cd43c66bae6c95faa1f`。
- 环境：合成 sandbox root `/tmp/r149-fakeroot`（双用户、Reality/raw），无 systemd/Xray/Nginx；80×24 真实 PTY。
- 范围：只到输入/确认页，不进入 dispatch，不执行真实事务。

## 文件

| 文件 | 内容 |
| --- | --- |
| `signal-matrix.json` | 首轮 14 例 PTY + 4 例非交互的 rc、marker、结果态、0 写入 |
| `pty/*.pty.log` | 每例原始 PTY 流（含 ANSI），未清洗 |
| `noninteractive/*` | devnull / pipe / `--json` / redirect 的 rc、ESC 计数与输出 |
| `replay_signal_matrix.py` | 已提交的重放器：校验二进制 SHA 后按归档 inputs/action 重放 |
| `replay-signal-matrix.json` | 2026-12-17 重放结果，18/18 与归档一致 |

## 重放

```bash
python3 -u replay_signal_matrix.py --bin /tmp/idleleo-r149 \
  --root /tmp/r149-fakeroot --out /tmp/replay-p1a --all
```

重放器拒绝与归档 `binarySha256` 不一致的候选；它不写 sandbox root，不启动服务。日志见 `../gates/p1a-replay.log`。

## 边界

14/14 PTY 与 4/4 非交互为 PASS；`0 写入`只说明该 sandbox root 未变，**不是**活动事务回滚证据。端口修改、备份恢复、事务执行阶段的 SIGINT 与真实回滚仍为 `NOT_RUN`，需要 root + systemd 一次性节点。
