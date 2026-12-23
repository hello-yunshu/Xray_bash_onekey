# 11 — 测试与历史验收真实性（Agent H）

| ID | 级别 | 标题 | 状态 |
|---|---|---|---|
| H-01 | P1 | 历史验收证据绑定旧提交/旧二进制，未覆盖最终 HEAD 50a277cbb | verified |
| H-02 | P1 | 本地工作树含 10 个未提交产品代码改动（含 publish-go-bridge.yml 工作流），未被任何 HEAD 证据覆盖 | verified |
| H-03 | P2 | ledger 证据 run.json 不绑定 commit/二进制 SHA/时间戳；signed-stage 信任证据内 rc，不重跑夹具 | verified |
| H-04 | P2 | 夹具弱断言静态扫描仅匹配字面量 check(True；恒真/空断言/只查命令存在等变体不检测 | verified |
| H-05 | P2 | L0 oracle 固定旧 Bash 提交 3b2a5045（v3.3.6），与交付默认入口 v3.3.7 3801751 不一致；L0 仅覆盖 83 个纯函数契约 | verified |
| H-06 | P3 | 入仓历史证据含 8 个悬空符号链接；evidence hygiene 不检测 dangling symlink | verified |
| H-07 | P3 | run_parity.py scope_limit 文案过期：写“Only 7 pure function contracts”，实际 functional_cases 为 83 条 | verified |
| H-08 | P2 | audit-verify-* 六类验收工作流仅触发旧分支 audit/pre-release-20261220；当前 HEAD 不会复跑，CI 全绿绑定旧提交 4d0ec907 | verified |
| H-09 | P3 | 关键门禁证据上传 if-no-files-found: warn，证据缺失不使 job 失败 | verified |
| H-10 | P2 | 本地沙箱无法独立重跑 Go 全量测试、真机夹具与六类 CI；相关结论本轮未能在候选上复核（环境限制，未证实缺陷） | limitation |

## 解释

- H-01：历史验收证据指向旧提交/旧二进制，不覆盖候选 HEAD。
- H-02：H 审计时本地工作树包含本轮并发产品修复（10 个未提交文件），非产品缺陷；最终候选须冻结提交后重跑证据。详见 `work/H_TESTS/REPORT.md` 与 `findings.json`。
- H-05：`publish-go-bridge.yml` 的 legacy checkout 旧 pin 已改为 v3.3.7 `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`；**但 `run_parity.py` 等 L0 oracle 仍冻结在 v3.3.6 `3b2a5045`，尚未对齐**。L0 仅 83 个纯函数契约，不能外推全量对等。
- 其余：ledger 证据未绑定 commit/SHA、弱断言扫描、audit-verify 仅旧分支自动触发、warn 不阻断，列为后续测试基础设施改进。
- 结论：门禁框架本身 fail-closed 属实（负向注入 7 例全部失败、无硬编码 PASS）；但历史证据绑定旧提交且当前工作树曾脏。**H 建议 NO-GO**：必须在干净候选提交上重跑完整 release gate/六类验收并绑定 SHA。


## 第二轮更新（46e44cb4934b）

H-03 证据绑定、H-04 弱断言扫描、H-05 L0 v3.3.7 对齐、H-07 文案、H-08 触发范围、H-09 证据缺失 fail-closed 已修复并自测（24 Python tests OK；28 夹具 0 违规；历史证据绑定负向拒绝 rc=2）。H-01/H-02 仍需在受保护 CI 以冻结提交重跑并绑定 SHA；本次本地全量测试已在隔离 netns 执行（仅一个用例因无 IPv4 环境告警，宿主复跑通过）。


## 第三轮更新（6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62）

本地门禁实测：24 Python tests OK；L0 83/83 MATCH（非可信 adapter，不认证）；F01–F28 严格因脏树 fail-closed，诊断 PASS=4/FAIL=4 环境/BLOCKED=20；release gate 非 CI 退出 3；arm64 交叉编译成功未执行。完整受保护 CI 需在干净 checkout 的 `6b0a2e977b880a5ed75d5d0bab37ca2d9b2d2d62` 重跑。


## 第四轮更新（58a6b01fbedf5c6622a74038adde600e22f9c57c，二进制 `89cf76c0f3f8f8717318c725ebd5d4bd9ae368a98af80470b342de32a762f234`）

- 干净候选（audit-vm 独立 checkout，工作树干净）实测：L0 `83/83 MATCH; SOURCE_BUILT_NATIVE_GO_L0; release_certified=False`；F01–F28 **PASS=26 / FAIL=2 / BLOCKED=0**。F21 仅因 VM 外网访问 `ip.im` 返回 403 触发分享地址告警；F22 仅 Bash 基线对比因缺预编译 zig `rill-xray-agent-manage` rc=127（Go 侧 64 项通过）。证据 `work/VM4/`。
- 此前第三轮“i18n 1695 通过”在干净 `6b0a2e977` 上不成立（`catalog_keys.json` 改动未提交）；第四轮提交 `7433f3cc` 修复后干净树 `translate_go.py --check` 1699 messages、`check_go_user_messages.py` 171 sources 通过。
- 受保护 CI（release gate/六类 audit-verify/证据上传）仍需在干净 `58a6b01fbedf5c6622a74038adde600e22f9c57c` 上由 GitHub Actions 重跑并绑定 SHA/UTC；本地无法触发。


---

# 第五轮 P2/P3 返工记录（2026-12-23，审计分支）

- 基线恢复提交：`d18f3daaa5cd673a2c7e14300142fbe4d1debdf8`（常规提交，从 `c3b24bdb8` 恢复 `04`/`parity-matrix`/`05`/`stats`；未 force-push）
- i18n 修复提交：`6cb17db55`、`3a1ee9834`（补齐新诊断 allowlist、8 条 usage catalog 六语言条目与 `usageMessageKeys`）
- **最终候选（product_commit）：`c68165865837b17f4a6e9bed92b0299d0f9eb5d2`**
- 候选二进制（Linux arm64，`go build -trimpath -o /tmp/idleleo-p2p3-r5 ./cmd/idleleo`，`go version -m` mod 版本含 `c68165865837`）SHA256：`11a9fb4ca8d0728bc24f2ab27f590b882600af08aedc4c4e025a86510f539755`
- 本轮关闭 **66 / 120** 项（均有独立源码位置、测试名、命令与断言并在 Linux audit-vm 实跑 PASS）；**54 项仍开放**（P2=26、P3=28：PARTIAL 52 / MISSING 1 / UNVERIFIED 1），未宣称全部完成。
- 最终结论：**未完成 / NO-GO**（未满足 120 项全部关闭、独立审核 120 PASS、干净候选 L0 与 F01–F28 重跑）；Bash v3.3.7 仍为默认入口，未改 main、未打 tag、未发 Release。

- 第五轮 i18n 干净树门禁修复：`translate_go.py --check` 1707 messages；`check_go_user_messages.py` 183 源码 0 findings。全量 `go test` 在 macOS/audit-vm 仍有既有环境性失败（ELF 夹具、root/组权限、预装 xray、bridge 权限夹具），未改写为通过；原始日志 `work/P2P3-final/test-output.log`。独立审核子 Agent 未启用，`REVIEW.md` 仅主 Agent 自审。
