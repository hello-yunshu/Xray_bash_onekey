# 11 测试完整性（实测覆盖返工）

- 分支：`fix/final-deep-audit-20261224-measured-rework`；最终产品代码提交：`427025bc9de928e8dbfc4969c16a9bad9cd06367`（共同基线 `2e3ea25b0`，保留此前 `eb23164f5`、`1113bdb4b`、`5f24f2356`）。
- 证据目录：`closure-evidence/measured-rework-20261224/`。探针脚本 `run_measured_probes.py` 每次运行在全新 `/tmp/xa-measured-rework-*` 工作目录重建 `idleleo`、`idleleo-candidate`、`idleleo-recover`、`parity-adapter` 与 Pebble；`environment.txt` 和每条探针日志记录 `product_commit=427025bc9`、四个产品二进制 SHA256、Go/Bash/Nginx 版本与平台；`measurement-results.json` 记录 `passed=297 failed=0` 及二进制 SHA256。
- 297 条探针全量重跑 `PASS=297 FAIL=0`；155 条原测试/旧日志行由 `run_test_backlog.py` 在最终产品提交上定向重跑，全部日志位于 `tests/<ID>.log`，无 `[FAIL]`；矩阵 452 行 Evidence 全部指向本目录（覆盖日志 297 + 定向日志 155 对应的矩阵行）。
- `p_geodata_refresh` 的硬编码 `True` 已删除，改为请求路径/返回资产/版本/目标文件/新版本/坏校验和保留断言；`p_traffic` 要求 rc=0 且精确输出；`p_permissions` 检查实际文件 mode/owner/group；关键行改用精确断言（C-318 低于/达到/超过 cutover、有效/无效/缺失签名；C-319/C-320/C-322/C-324/C-325/C-326 使用真实隔离夹具断言主要逻辑、退出码、文件和失败路径）。
- 33 个环境变量行走真实命令路径（`p_env_behavior`），每行 notes 标明局部边界；不再用 status/help 两处输出代表全链路。
- 5 条 NOT_APPLICABLE 行在矩阵中标记“未验证”并写明不适用理由与对照日志，不计入 447 适用项覆盖率。
- 硬边界：本云主机无 `.223`/`.87` 主机、QEMU/KVM、Docker、GitHub 凭据；真实 systemd/存量迁移/arm64/远端 CI 未在本轮执行，未伪称通过；隔离验证使用临时 root、用户+挂载/网络命名空间、本地 Nginx、Pebble 测试 CA、本地 HTTP/mock 服务。门禁结果见 `closure-evidence/measured-rework-20261224/gates/`。
