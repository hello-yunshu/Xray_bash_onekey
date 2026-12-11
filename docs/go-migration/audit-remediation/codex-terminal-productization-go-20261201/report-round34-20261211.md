# Round34：首页/用户页降噪与诊断索引化

日期：2026-12-11
分支：`work/go-hardening-parity-20261119`
产品提交：`e5d3eeefa223a018c06aed51b1e8a7f7e12833da`
最终候选 `idleleo` SHA-256：`f4fee8fa864cdacea638d20ada25bed3006e01aef97f97d6c6bc53343e375180`
结论：**ROUND34_INFORMATION_HIERARCHY_UX_INCREMENT / GOAL_NO_GO_OPEN**

## 修前实际问题

直接读取真实 PTY 与 PNG 后确认，而不是仅依据历史报告：

1. 40 列首页把 Xray、Nginx、协议、端口、用户和证书拆成最多六行；英文 `Nginx: Not applicable` 过长，即使健康服务合并后仍会重新拆行。
2. 用户页同时显示节点统计、`Selected: <user>`、列表 `▸ · Primary` 和两行“主用户不可删除”，对象与限制被重复叙述。
3. 主用户按 `R` 后，完整原因写入 stderr，下一次列表重绘/清屏可能使提示一闪而过。
4. “全部检查”按原始顺序一次输出所有 Message、Detail、Cause、Suggestion 和五条 Limitations；80×24 首屏会滚到后半段，失败原因与页面标题反而离开可见区域。

## 修后产品行为

- 首页在 `<=60` 列使用短事实：服务、协议/端口、用户/证书各尽量一行；`N/A`、未知、警告和错误仍有文字与色调，不把未知渲染成健康。宽屏保留完整标签和既有层级。
- 用户列表以 `▸` 表示选中对象，不再重复 `Selected`；主用户只在 `R` 行尾显示“受保护”，完整解释保留在 `?`。按下 `R` 后进入可停留的阻止结果页，按 `0` 返回，不进入确认或事务。
- 诊断“全部检查”改为分页索引：FAIL → UNKNOWN → WARN → OK/SKIP 稳定排序；每页 5 项（窄屏/矮屏）或 8 项。数字键打开对应绝对索引的单项详情，`N/P` 翻页，`?` 查看全部证据限制，`0` 返回。
- 单项详情保留完整多行 Detail、Cause、Suggestion、检查 ID 和 evidence level；没有删除通过/跳过项或任何限制。动态英文 Message 仍只在详情中出现，尚未全部六语化。
- 新增 17 个六语 catalog key，总计 **965**。新增真实任务循环测试覆盖第二页第一项、详情返回、限制帮助和不重跑报告。
- 独立审查未发现 P0/P1；其 P2“合并失败时短标签未写回”已修复并回归。

## 真实验证

在一次性 Docker/systemd 容器中通过当前 Go 核心完成真实 Reality 安装：Xray `active`、`*:443` 监听、配置校验通过、1 个主用户。安装命令为非交互 CLI，因此本轮**不把它写成新的菜单安装全程验证**；Round33 的真实菜单安装证据另行保留。

最终提交的干净工作树执行：

- `go test -count=1 ./...`：rc=0。
- `go vet ./...`：rc=0。
- `go test -race -count=1 ./internal/cli ./internal/change ./internal/legacybridge ./internal/i18n`：rc=0。
- `translate_go.py --check`：965 条通过；Python i18n 56/56；127 个 Go 源扫描通过。
- 颜色门禁：93 passed / 0 failed。
- `e5d3eeefa` 七个主 workflow、real-root acceptance 与 Privacy Guard 全部 success。

最终二进制完成 **45 份真实 PTY**，经脱敏和 VT100/pyte 重建为 45 份可见文本与 45 张 PNG。覆盖六语 40×24 首页、六语用户页（英文为 80×24）、中英文诊断摘要/索引、中文详情/限制和英文 120×40 首页。`summary-check.json` 的 16 组可见屏语义检查通过；证据隐私扫描 97 文件 0 命中。

修前对照使用同一真实节点的 Round34 早期候选画面，修后使用 `f4fee8fa…`；这些是由真实 ANSI 转录重建的终端图片，不是设计 HTML，也不是物理终端照片。

## 尚未关闭

- 没有重拍并独立签收全部 18 屏，也没有取得负责人对 `e5d3eeefa` 的视觉接受；本轮只关闭上述具体信息层级问题。
- 未重新执行真实客户端请求、Nginx/TLS 全拓扑、端口变更、备份恢复、迁移或更新业务；不能因首页显示 active 就宣称完整数据面通过。
- doctor 动态消息/Cause/Detail、其余 UsageError 与 service/stats/ops 报告仍未全部本地化；在线 Actions 翻译未运行。
- Windows Terminal/ConPTY、原生 RTL 塑形、手机 SSH、完整六语 × 40/80/120 × 24/40 组合未在本轮穷尽。
- D2-07、D2-13、正式 OPS 重签、main 合并/tag/release/生产 VPS 边界不变。

**整体仍为 NO_GO / OPEN。CI 全绿和本轮截图改善都不等于 Goal 完成。**
