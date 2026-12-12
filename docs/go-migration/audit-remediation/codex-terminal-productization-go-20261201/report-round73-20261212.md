# Round73：Windows/WSL 真实终端入口、原生构建阻断与 CI 对账

日期：2026-12-12。

**结论：取得 Windows 11 OpenSSH/ConPTY → WSL Ubuntu 24.04 的四种真实会话证据；Windows 原生 amd64 构建因既有 Unix-only 系统调用失败，原生 Windows 支持仍 OPEN。`48a28068e` 的 8 个可见 CI 全部 success。整体 Goal 仍 NO_GO / OPEN。**

## 实测范围

从 macOS SSH 客户端连接 `192.168.3.87` 的 Windows OpenSSH，再启动 WSL 中的 r72 Linux 候选。链路包含 Windows conhost/ConPTY 控制序列，不是仅在 Linux 上模拟 Windows 尺寸。

- English 80×24：首次安装页完整，0 正常退出，688 bytes。
- 中文 80×24：首次安装页采集成功，0 正常退出，697 bytes。
- 波斯语 80×24：首次安装页采集成功，0 正常退出，863 bytes；重建图可见波斯语文本，但这不是原生 RTL 阅读顺序验收。
- 中文 40×24：采集成功，0 正常退出，668 bytes；图片未完成独立目视。

原始、脱敏和 VT 重建文件分别在 `evidence/round73-20261212/wsl-conpty/`。采集只进入空 root 的未安装首页并退出，没有执行安装或服务变更。

## 明确未证明

1. `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` 构建失败：`internal/host/lock.go` 使用未定义的 `syscall.Flock/LOCK_*`，`internal/acme/acme.go` 使用未定义的 `syscall.Stat_t`。因此没有 Windows 原生 `.exe`，也不能把 WSL 结果称为原生 Windows 支持。该失败位于既有平台适配代码，不是 Round72 Nginx 文件的编译错误。
2. 未自动操作 Windows Terminal 图形窗口；虽然系统存在 `wt.exe`，本次实际链路是 OpenSSH/conhost/ConPTY。
3. 未覆盖物理 Windows 控制台、真实手机 SSH、已安装节点服务管理、Windows 服务管理器或原生波斯语 bidi/ shaping。
4. 前四次采集因后续 WSL 调用看不到先前 `/tmp` 候选而停在 shell“文件不存在”，未进入产品；改用稳定 WSL home 目录后成功。失败尝试的事实保留在汇总，不计为产品截图。

## CI 与证据

`48a28068e` 的 Go parity stage、production parity/release qualification、real-root、Test Install、CLI catalog、preview qualification 和 Privacy 共 8 个可见运行全部 success。该提交是 Round71/72 证据账本提交，产品代码仍是 `ab5620bdb`。

- [WSL/ConPTY 汇总](evidence/round73-20261212/gates/wsl-conpty.json)
- [Windows 原生构建失败](evidence/round73-20261212/gates/windows-native-build.json)
- [CI 快照](evidence/round73-20261212/gates/ci-runs-snapshot.json)
- 隐私扫描：0 findings；完整性清单：`evidence/round73-20261212/SHA256SUMS`。

在线 Actions 翻译生成 job 仍要求 `workflow_dispatch` 且 `github.ref_protected == true`。当前授权开发分支不满足，未修改保护条件、未索取或暴露密钥，在线生成继续 OPEN。

未合并 main、未打 tag、未发布、未操作生产 VPS。
