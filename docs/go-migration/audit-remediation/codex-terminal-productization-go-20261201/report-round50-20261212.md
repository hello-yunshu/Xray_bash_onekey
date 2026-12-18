# Round50：添加用户高级 UUID、多用户选择与删除预览补证

日期：2026-12-12。分支：`work/go-hardening-parity-20261119`。

**整体仍 NO_GO / OPEN。** 本轮关闭独立复核指出的“添加用户没有高级 UUID 入口”产品缺口，并补上真实多用户列表、删除预览/结果及添加/删除事务证据。高级 UUID 只在最终确认后进入既有 Go 核心事务；没有另建业务逻辑。本轮没有验证新用户的数据面或被删用户旧会话断开，也没有取得最终候选的 `result-ok` 端口客户端成功页，因此不扩大为 18 屏或整体验收通过。

## 候选与门禁

- 代码基线：`8987ad8ac`；产品提交号以顶层 `evidence-index.json` 为准。
- 最终实测候选：`idleleo-r50d`，SHA-256 `2396cc89d9bcff0520c00a0891a882182c7c34015f146abfc5e7d9618ea5a9c2`。
- `.223` 的 Go 1.27.4 容器实际执行：`go test -count=1 ./...`、`go vet ./...`、`go test -race -count=1 ./internal/cli` 全部通过；日志见 `evidence/round50-20261212/gates/`。
- `go test ./internal/cli ./internal/i18n -count=1` 通过；`translate_go.py --check` 通过，catalog **1107** 条，manifest 同步为 **1107** 个键。
- 初次 Round50 测试曾因旧断言直接查找未考虑终端换行的 UUID 文案而失败；该失败日志保留为 `gates/initial-test-failed-superseded.log`，没有计入通过结果。修正为规范化可见文本断言后重新执行全部门禁。
- 高级 UUID 支持带连字符的 RFC4122 形式和 32 位裸十六进制；后者在菜单层规范化后传给核心。核心仍权威校验 UUID、重复邮箱/UUID、VLESS inbound 和事务差异。
- 再次进入高级页时，`0` 返回并保留已暂存值；显式留空清除暂存值并恢复核心自动生成；非法十六进制留在输入页重试。回归测试覆盖“未最终确认不得产生命令”“确认后才带 `--uuid`”和“再次留空清除”。

## 真实 PTY 与业务状态

环境为 `.223` 上的一次性 `idleleo-r43-partial`，不是生产 VPS。最终候选通过 `docker cp` 放入容器并核对 SHA-256，所有写操作均带一次性容器确认环境变量。

有效流程：

1. 用户分类页选择 `2`，再选择 `2` 进入添加用户；名称页明确 UUID 自动生成及确认页有高级选项。
2. 输入 `r50uuid`，确认页显示对象、真实 root 写入/重启影响和 `A 高级选项：指定 UUID`。
3. 高级页输入 32 位裸 UUID `11111111222233334444555555555555`，返回确认页后显示“已指定自定义 UUID：确认后才会写入”；此时尚未执行事务。
4. 再次进入高级页并留空，确认页的暂存提示消失；随后重新指定同一 UUID 并最终输入 `1`。
5. 结果页显示 `COMMITTED`、配置已提交，同时明确“尚未验证客户端连接”。直接读取配置确认新增 `r50uuid`，UUID 为预期值。
6. 多用户列表显示 `me@hey.run · 主用户` 与 `r50uuid`；选择后者后 `R` 进入删除预览。预览明确目标、inbound、其他用户/shared short ID 不变、既有会话可能中断、写入配置并重启 Xray 以及新连接失效。
7. 最终确认删除后显示 `COMMITTED`；返回列表只剩主用户。配置 SHA-256 恢复为本轮添加前的 `41a2a97af8313af68da20816955a2d192ea94d9d1dd39d971a766b1d17071c60`，Xray `active`，无残留 `r50d` 菜单进程。

最终画面（80×24、中文，PTY/VT100 重建，不是设计样例或物理终端照片）：

- [名称页与高级提示](evidence/round50-20261212/screenshots/add-user-name-final-zh-80x24.png)
- [确认页高级入口](evidence/round50-20261212/screenshots/add-user-confirm-advanced-entry-zh-80x24.png)
- [高级 UUID 输入页](evidence/round50-20261212/screenshots/add-user-advanced-uuid-zh-80x24.png)
- [UUID 已暂存但未写入](evidence/round50-20261212/screenshots/add-user-uuid-staged-zh-80x24.png)
- [再次留空清除暂存](evidence/round50-20261212/screenshots/add-user-uuid-cleared-zh-80x24.png)
- [最终确认](evidence/round50-20261212/screenshots/add-user-uuid-final-confirm-zh-80x24.png)
- [指定 UUID 添加结果](evidence/round50-20261212/screenshots/add-user-uuid-result-zh-80x24.png)
- [真实多用户列表](evidence/round50-20261212/screenshots/users-list-multi-zh-80x24.png)
- [删除预览](evidence/round50-20261212/screenshots/remove-preview-final-zh-80x24.png)
- [删除结果](evidence/round50-20261212/screenshots/remove-result-final-zh-80x24.png)

早期 Round50 的 `r50-temp` 九张画面保留在原目录，作为同一产品方向的过程证据；最终 `r50d` 十张是本报告的绑定候选。早期 `r50b` 高级页和成功帧不绑定最终补丁。

## 采集事故与无效证据

- 采集器曾在用户分类页误发 `a`（该页只接受数字），以及在列表尚未加载时把 `r50uuid` 当成菜单选择；这些输入未产生事务。
- 一次错误时序使 UUID 字符串被当作用户名并最终确认，真实创建了该误命名用户。对应帧**不是**“指定 UUID 成功”证据，未纳入最终十张画面。随后通过正式用户列表选择该用户、`R`、确认删除，配置恢复原哈希。清理转录只保留在远端工作目录，不计为产品通过截图。
- 多个超时/失败脚本留下的一次性容器内 PTY 进程已按精确候选路径结束；最终检查无 `r50d` 残留。
- 交接摘要曾把该容器最终端口记为 `18109`。只读核对表明当前入站为 `127.0.0.1:18086`，`18109` 是历史备份序列中的前序端口。本报告以当前配置、监听和运行时状态为准；本轮没有迁移端口。

## 范围与未关闭项

- 高级 UUID 与本轮用户流程只有中文 80×24 最终真实 PTY；其余五语、40/120 列、ASCII/RTL 和 owner 视觉签收仍需矩阵验证。
- `COMMITTED` 只表示事务提交；未验证 `r50uuid` 的真实客户端连接，也未验证被删用户既有会话的断开时刻。
- 删除预览符合契约“不承诺强制断开”的边界；80 列与紧凑版措辞详略不同，但均未声称保证即时强断。
- `port-preview` 的 Nginx/TLS 双端口真实拓扑、最终 `result-ok`、`result-error` 剩余语言/尺寸、`result-partial` 全矩阵、全拓扑复验、D2-07/D2-13、在线 Actions 翻译和正式 OPS 继续开放。
- 后续 Round51 已在同一最终候选上补齐 direct Reality 的 `result-ok` 六语 80/40 列及独立新端口客户端探针，详见 `report-round51-20261212.md`；该后续结果不回写为本轮用户新用户数据面验证。
- 本轮未合并 main、未打 tag、未正式发布、未操作生产 VPS。
