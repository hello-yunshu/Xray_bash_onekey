# M_TEST_INFRA 修复清单（测试基础设施 / 验收真实性）

- 仓库：`Xray_bash_onekey`
- 分支：`audit/final-deep-audit-20261223`
- 基线 HEAD：`3d047cffe6cf6a6199d7a32e210ed322dfdaf9a3`（已用 `git rev-parse HEAD` 核对一致）
- 范围：`tests/go-parity/**`、`tests/**` 验收/ledger 脚本与所列工作流
- 边界：未推远端、未打 tag、未发 Release、未改 `main`；未修改
  `publish-go-bridge.yml`、`docker/**`、`packaging/**`、`README*`、产品 Go 源码
  （`internal/**`、`cmd/**`）、`internal/i18n/**`。

## 环境与执行口径

- 本项在离线/受限网络沙箱完成；所有结论区分「真实执行」与「环境边界」，未伪造成功。
- 本地未在受保护 CI 重跑六份验收套件，也未执行 F01-F28 真实夹具（无 Go toolchain /
  root / 容器真实链路）；相关结论均标注为待 CI 复核。
- 未做任何提交；所有改动待主代理统一提交。

## 逐项修复

### H-03 ledger/run.json 证据绑定（commit SHA / 二进制 SHA256 / UTC 时间戳）

修改文件：
- `tests/go-parity/parity/scripts/run_gate_inventory.py`
- `tests/go-parity/parity/scripts/run_parity.py`
- `tests/go-parity/parity/features/fixture_support.py`
- `tests/go-parity/parity/scripts/check_signed_stage.py`
- `tests/go-parity/parity/tests/test_signed_stage_binding.py`（新增，5 个用例）

机制：
- 每份 `run.json` 现在记录 `productCommit`（二进制来源提交）、`goBinSha256`
  （二进制摘要）、`generatedAt`（UTC ISO 时间戳）；`fixture-result.json` 同口径记录，
  两份记录交叉校验提交与摘要一致性。
- `check_signed_stage.py` 新增参数：`--expected-commit`、`--expected-bin-sha256`、
  `--require-binding-match`。传入后：
  - 证据缺少绑定字段 → fail-closed；
  - 证据提交与期望提交不一致 → fail-closed；
  - 证据二进制摘要与期望摘要（或本次 CI 构建的二进制）不一致 → fail-closed；
  - `run.json` 夹具名不匹配、`rc != 0`、证据文件缺失仍按原规则拒绝。
- 不传强制参数时，脚本仅做结构与 rc 校验并在报告里记录绑定信息，不把历史证据
  当作当前构建的通过证据。
- `go-preview-qualification.yml` 的 signed-stage 步骤已接入：把本次构建二进制摘要
  与 `GITHUB_SHA` 作为期望绑定传入 CI 校验。

自测（真实执行）：
- 单元测试 `test_signed_stage_binding.py`：绑定一致通过；提交不一致拒绝；二进制摘要
  不一致拒绝；缺绑定字段拒绝；夹具名不匹配拒绝。见 `logs/unit-tests.log`（24 OK）。
- 负向用例：对现有历史证据传入 `--expected-commit deadbeef`，脚本退出码 2，
  输出 `evidence does not record productCommit`。见 `logs/signed-stage-negative.log`。

### H-04 弱断言扫描（不再只匹配字面 `check(True`）

新增文件：
- `tests/go-parity/parity/scripts/check_fixture_assertions.py`
- `tests/go-parity/parity/tests/test_weak_assertions.py`

修改文件：
- `tests/go-parity/parity/scripts/check_release_gate.py`（集成扫描器，替换原字面匹配）
- `tests/go-parity/parity/tests/test_fail_closed.py`（隔离目录补齐扫描器副本）

扫描规则（静态启发式，非行为证明）：
1. 恒真断言：`check/need/ok/bad(True|1)`、`assert True/1`、裸 `assert`；
2. 恒真条件：`if True:` / `if 1:`；恒布尔赋值：`ok/passed/result/flag = True/False/1/0`；
3. 无断言夹具：没有任何 `check/need/ok/bad` 调用；断言数少于 `MIN_ASSERTIONS=2`；
4. 仅命令存在/退出码断言：调用了命令（`self.run(`、`subprocess.run(`、`need_tool(`、
   `shutil.which(`）却没有任何输出/状态/文件/JSON 内容比较；
5. 空测试体：`main(f)` 只有文档串 / `pass` / 注释。

自测（真实执行）：
- 单元测试覆盖：强夹具通过；恒真断言、空体、仅 rc、恒赋值、断言不足均被标记；
  并对 28 份真实夹具做回归，不允许出现「无断言 / 空体」误报。
- 扫描全部真实夹具：`assertion scan: 0 violation(s) in 28 fixture(s)`，见
  `logs/script-checks.log`。

### H-05 L0 基线对齐 v3.3.7（`380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`）

本地核对（真实执行，`git cat-file` / `git show`）：
- v3.3.7 提交 `380175139a0...` 对象本地存在；
- `git show 380175139a0:install.sh` 的 SHA256 =
  `9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22`，
  与工作树 `install.sh` 字节一致；
- 旧 v3.3.6 提交 `3b2a5045fec4535e189a0b25ca27dc534945bab5` 对象本地不可用，
  旧基线无法在本沙箱重新核对，未伪造其内容。

修改文件：
- `tests/go-parity/parity/scripts/run_parity.py`：`PIN` 与 `PINNED_INSTALL_SH_SHA256`；
- `tests/go-parity/parity/scripts/run_gate_inventory.py`：`PIN` 与 `INSTALL_SH_SHA256`；
- `tests/go-parity/parity/cases/feature_contracts.json`：`baseline_commit`；
- `.github/workflows/go-parity-stage.yml`、`.github/workflows/go-release-qualification.yml`：
  legacy checkout ref 对齐 v3.3.7；
- `tests/go-parity/parity/ci/go-parity-stage.yml`、
  `tests/go-parity/parity/ci/go-release-qualification.yml`：历史快照内旧 ref 同步对齐。

遗留（环境边界，需在冻结提交上重跑）：
- 旧 v3.3.6 夹具证据 `parity/evidence/f01f28-20261119/` 绑定的是旧二进制摘要
  `e9e4f359...`，本地无法重绑；该批证据仍属历史记录，不能作为当前候选的通过证据。
- 除运行入口与主契约（PIN / install.sh 摘要 / ledger baseline / legacy ref）外，
  未逐份回灌旧夹具的历史快照；这部分以冻结提交上的真实重跑为准。

### H-07 `run_parity.py` scope_limit 文案

修改文件：`tests/go-parity/parity/scripts/run_parity.py`

- 文案从「Only 7 pure function contracts」改为按实际用例数动态生成
  （当前 `functional_cases.json` 共 83 条），并明确写出：
  `N/N does NOT imply full behavioral equivalence with the Bash baseline`，
  即 83/83 不代表全量行为等价。

### H-08 `audit-verify-*.yml` 触发范围

修改文件（六份）：
- `audit-verify-systemd.yml`、`audit-verify-network.yml`、`audit-verify-bbr.yml`、
  `audit-verify-relay.yml`、`audit-verify-arm64.yml`、`audit-verify-docker.yml`

策略（已写入工作流头注与分支注释）：
- `push` 触发仅覆盖审计分支：保留旧 `audit/pre-release-20261220`，新增当前
  `audit/final-deep-audit-20261223`；
- 重型 systemd/网络/relay/arm64/docker/BBR 验收**不挂到每次 main push**，避免把重型
  验收误触发到 main；`workflow_dispatch` 保留，用于对 main 或候选 ref 手动触发；
- 不做任何 release / tag / main 分支变更。

### H-09 证据上传缺失 fail-closed

修改文件：
- 六份 `audit-verify-*.yml`：证据上传 `if-no-files-found: warn` → `error`；
- `.github/workflows/go-preview-qualification.yml`、
  `.github/workflows/go-release-qualification.yml`、
  `.github/workflows/go-realroot-container.yml`：`warn` → `error`，并在上传前新增
  「证据目录必须存在至少一个文件」的显式校验步骤；空目录直接退出码 2，不再上传空产物。

说明：
- `.github/workflows/go-parity-stage.yml` 当前没有 artifact 上传步骤，证据由步骤内联
  校验，因此无 `warn` 项可改；
- `test-install.yml` 的诊断性上传保持 `ignore`（不在本项 fail-closed 范围）；
- `go-i18n.yml`、`go-native-artifacts.yml` 原本已是 `error`。

### H-01 / H-02 历史证据旧提交 / 脏工作树（证据链重建项）

新增文件：`tests/go-parity/parity/scripts/check_clean_snapshot.py`

能力：
- 解析仓库 HEAD，可选与 `--expected-commit`（或环境变量 `GITHUB_SHA`）比对；
- 拒绝脏工作树（未提交/未跟踪路径），除非开发用途显式 `--allow-dirty`；
- 输出 JSON 快照：HEAD SHA、短 SHA、UTC 时间戳、脏路径清单、是否匹配；
- 报告内注明：完整门禁与六份验收必须由受保护 CI 在该冻结 HEAD 重跑，绑定旧提交的
  历史证据不得复用为通过证据。

本地边界（真实记录）：
- 沙箱 overlay 文件系统极慢，`git status` 在 120 秒内未能完成，脚本按超时退出，
  未取得完整脏路径清单；快照脚本本身可在正常 runner 上运行。
- HEAD SHA 已记录到 `logs/head-sha.txt`：`3d047cffe6cf6a6199d7a32e210ed322dfdaf9a3`。
- **需主代理在冻结提交上重跑**：clean-snapshot 校验、六份验收套件、F01-F28 真实夹具；
  本项未伪造「全量 CI 已跑通」。

### I-02 / I-10 基线文档口径（仅测试 / CI 文件内注明）

- `tests/go-parity/parity/scripts/check_release_gate.py` 头注：rc.2 已发布产物早于后续
  main 修复；旧快照文档记录 v3.3.6 Bash 基线与 0.2.0-phase04 内置版本，不视为当前验收
  证据。
- `tests/go-parity/parity/scripts/run_gate_inventory.py` 汇总 JSON 增加
  `baselineNote` 同口径说明。
- 按要求未改动 `README*`；README 口径留给 Agent L。

## 自测命令与结果（真实执行）

| 项目 | 命令 | 结果 | 日志 |
|---|---|---|---|
| Python 编译 | `python3 -m py_compile scripts/*.py features/fixture_support.py tests/*.py` | 通过 | 终端记录 |
| 单元测试 | `python3 -m unittest discover -s tests -p 'test_*.py' -v` | 24 tests OK | `logs/unit-tests.log` |
| 弱断言扫描（真实夹具） | `python3 scripts/check_fixture_assertions.py` | 28 fixture，0 违规 | `logs/script-checks.log` |
| 脚本 `--help` | 7 个门禁/执行脚本 | 全部 OK | `logs/script-checks.log` |
| YAML 解析 | `yaml.safe_load` 全部 23 份工作流 | 全部 OK | `logs/yaml-parse.log` |
| 绑定负向用例 | `check_signed_stage.py --expected-commit deadbeef` | 退出码 2，拒绝历史证据 | `logs/signed-stage-negative.log` |
| 快照脚本 | `check_clean_snapshot.py --help` | OK；本地 `git status` 超时未完成 | 见 H-01/H-02 边界 |

附：`go-preview-qualification.yml` 中 `RELEASE_GATE_SHA256` 已按改动后的
`check_release_gate.py` 重新计算并核对一致（`977098c2...60710a`）；后续若再改门禁脚本，
需重算该 pin。

## 未完成 / 待主代理收口

1. 受保护 CI 上重跑六份验收套件 + F01-F28 真实夹具；当前本地不具备执行条件。
2. 旧 v3.3.6 夹具证据未重绑；需在冻结 HEAD 上由门禁重新生成证据与摘要。
3. 本地 clean-snapshot 未完成完整 `git status`；需在正常 runner 上复核干净工作树。
4. 所有改动尚未提交，待主代理统一提交；本项未打 tag、未发 Release、未改 main。
