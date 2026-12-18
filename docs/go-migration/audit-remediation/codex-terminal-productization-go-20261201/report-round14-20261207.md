# 第十四轮增量验收报告 · 2026-12-07

## 结论

**完整 Goal 仍为 NO_GO / OPEN。** 本轮继续 D2-08 的源码版本对齐复核：历史账本描述的是任务契约固定的 Bash `0fa7052e`，而当前开发分支 `025a9d6d` 的 Bash `install.sh` 已包含之后的 `cp --remove-destination` 修复。我们在 Ubuntu `.223` 的一次性 Docker 中用当前真实源码、systemd、Xray 26.11.9、真实 Reality 客户端和 PTY 菜单完成活跃服务恢复回归，结果通过。历史冻结 Bash 的失败仍然是正确历史结果；当前代码回归不替代契约要求的 Bash/Go 固定版本同任务对照，因此 D2-08 仍 PARTIAL。

## D2-08 当前源码回归

- 当前 HEAD：`025a9d6d1901169718946938c2eba5d992c327fc`，分支 `work/go-hardening-parity-20261119`。
- `install.sh` SHA-256：`b754d9d98f1506388490776ee0445b6c0eb6b9c5d4d969ad5eac58ca2f6bb373`；恢复函数当前使用 `cp -a --remove-destination`。固定历史 Bash `0fa7052e` 使用普通 `cp -a`。
- 在 Docker 中，真实 Bash 备份恢复 PTY 菜单在 Xray 服务 active 时执行。恢复页显示成功；Xray 保持 active，443 listener 保持；Xray 配置测试为 `Configuration OK`。
- 备份前后 `install_config.json` SHA、运行 Xray config SHA、Xray 二进制 SHA 均精确相同。
- 三次真实 Reality/SOCKS 客户端探测：恢复前、Xray 仍 active 且刚恢复后、经 Bash 服务菜单停启后，均为 curl exit 0、HTTP 301、167 bytes。
- 后续服务菜单观察为 active→inactive→active；启动后 443 listener 回来。
- 完整脱敏 PTY、状态/哈希/监听/客户端日志、源代码哈希、复跑脚本和证据 SHA-256 见[当前源码活跃恢复证据包](evidence/business/bash-restore-active-current-20261207/README.md)。

第一次夹具运行因 crontab 文件路径被误建为目录而在业务动作前退出；第一次业务复跑的 service-stop runner 断言会吞退出码。两者均记录并明确排除，只有修正后的 `active-r2` 被用作权威运行证据。

## 仍未完成

1. **D2-07**：Go 对 Bash-owned 配置的 Guard 仍正确拒写；完整 Bash 定时写者 handoff 未完成。
2. **D2-08**：当前分支 Bash 活跃恢复已验证，但固定历史 Bash/Go 同任务比较仍 PARTIAL；历史冻结 Bash 的原失败未被抹除。
3. **D2-13**：缺真实安全可用的新版本正向 apply 与 Bash/Go 同任务 apply 对照。
4. **D2-14**：迁移后 Go 普通证书菜单和安全清理同根对照仍缺。
5. **环境项**：Actions 在线翻译凭据、原生 bidi、Windows 和手机 SSH 终端仍开放或受环境阻断。

本轮没有修改产品代码、Go Guard、验收口径或历史账本，没有合并主线、打 tag、发布或操作生产 VPS。当前开发 HEAD 的工作流状态与产品逻辑没有变化；本轮只新增证据与报告，提交后仍须对新 SHA 核验 CI。
