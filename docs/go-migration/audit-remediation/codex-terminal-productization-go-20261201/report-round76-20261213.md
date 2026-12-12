# Round76：修正 Round75 PTY 证据的 ANSI 分类

日期：2026-12-13。

**结论：`ad930f60c` 的 Test Install 失败已定位为证据文件命名问题，不是产品输出新增 ANSI 泄漏。两份原始 PTY 帧仅改名并保留全部字节，本地同一安全门禁恢复 101 passed / 0 failed。整体 Goal 仍 NO_GO / OPEN。**

## 失败证据

`ad930f60c` 的 Test Install 中，`security-regression / Run Phase 1 regression tests` 报告：

- `FAIL: no production output path carries a literal ANSI escape (found 150)`
- `Result: 100 passed, 1 failed`

150 项全部来自 Round75 的 `harness-did-not-reach-add.en.log` 与 `.zh.log`。这些文件是真实 PTY 原始采集，但当时未使用扫描器认可的 `.pty.log` 后缀，因而被归入 `production-output-risk`。

## 修正边界

- 改名为 `harness-did-not-reach-add.en.pty.log`、`harness-did-not-reach-add.zh.pty.log`。
- 不删除、不改写其中的终端控制序列，不修改 `test_color_output.py`，不增加路径级豁免，不降低任何阈值。
- 同步更新 Round75 报告、菜单覆盖清单和 `SHA256SUMS`；其余六个证据文件哈希不变。
- `ad930f60c` 的失败记录保留，不把该提交改写为 8/8 通过。

## 本地复核

- `python3 .github/test/test_color_output.py`：**101 passed, 0 failed**。
- ANSI inventory：`production-risk=0`、`docs=0`；这两份文件计入 `terminal-evidence`。
- `check_evidence_hygiene.py --mask`：0 findings。
- Round75 `shasum -a 256 -c SHA256SUMS`：8/8 OK。

上述检查证明证据分类和完整性恢复，不证明 Round75 未完成的真实添加 PTY 已补拍，也不关闭菜单设计、六语动态消息或其他整体验收项。

## 证据

- [颜色门禁完整输出](evidence/round76-20261213/gates/color-output.log)
- [ad930f60c 失败摘要](evidence/round76-20261213/gates/ad930-test-install-failure.log)
- [证据卫生](evidence/round76-20261213/gates/evidence-hygiene.txt)
- [ad930f60c CI 列表](evidence/round76-20261213/gates/ci-ad930f60c.json)

未合并 main、未打 tag、未发布、未操作生产 VPS。
