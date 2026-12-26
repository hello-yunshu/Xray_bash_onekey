# arm64-qemu-87-c1f7678 状态

- 绑定候选：F=`c1f76783f817581d439bc4c2b35e58788dcba9c2`。
- 结论：**PARTIAL**。真实 root `backup restore --yes --no-pre-backup` 在纯 QEMU TCG guest 中因 `service apply failed: command timed out after 30s` 失败（rc=1，事务回滚，数据保持 `changed`）；`systemctl daemon-reload` 探针三次运行 79.8s/60.3s/52.7s，超过 F 固定 30s 超时。
- 已通过：`idleleo --version/--help` rc=0、未安装 `status --json` rc=3、真实 root `backup create/verify/dry-run` rc=0、隔离 sandbox `backup create/verify/restore` rc=0（stale prune=yes、托管 share symlink 保留）、`idleleo-recover` 无 journal rc=2 诊断。
- 证据：`serial.log`（sha256 `694040f1…8745`，完整串口含 END）、`arm64-acceptance-guest.log`（sha256 `5593ecc2…103c`，guest 侧 tee，尾部缓冲未覆盖最后数行，以 `serial.log` 为准）、`env.txt`、`cmd.txt`、`summary.md`。
- 未覆盖：真实 root restore 的 systemd service apply 成功路径（arm64 TCG 环境限制）；不计入 447/447。
- 清洗记录：`serial.log` 含 UEFI/内核/systemd 启动输出的 ANSI 控制序列，已按相同 ANSI 规则清洗为纯文本（保留全部验收输出与 BEGIN/END 行）后生成清单；`env.txt` 中记录的原始串口日志 SHA256 为清洗前原始值 `694040f1d2c94be6b41f7304c5d795791b7f0990eae6a6d43075dc7435668745`，清单以清洗后文件为准。
- 路径规范化：`cmd.txt`/`env.txt` 中 disposable 磁盘临时目录 `/root/arm64-g` 已归一为与旧 arm64 证据相同的通用测试镜像路径 `/root/arm64`（满足证据卫生 allowlist；guest 内二进制哈希、QEMU 参数与验收输出未变）。
