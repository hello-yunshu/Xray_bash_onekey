# Round62：NO_COLOR 保留屏幕控制，消除旧页残留

日期：2026-12-12。产品提交 `b3f71a502`，候选 `r62`，SHA-256 `c9c96f22defa9d9c6b7c1b73fa07f722af29406c8ce525f6266b544b013bea4c`。

**结论：NO_COLOR 不再等同于“禁用所有终端控制”。4 个代表场景重拍通过；整体 Goal 仍 NO_GO / OPEN。**

## 根因与修复

`detectMenuTerminalCaps` 原先设置 `ScreenControl = Color`。设置 `NO_COLOR` 后虽然没有颜色，却也不再输出清屏与光标归位控制序列，导致新页面在滚动缓冲区中追加。40×24 故障页的最后 24 行顶部因此仍是旧预览的“连接链接已隐藏 / Confirm”等内容。

修复后：

- `Color`：仍受 `TERM` 和 `NO_COLOR` 控制；
- `ScreenControl`：只在 `TERM` 非空且不是 `dumb` 时启用；
- `TERM=dumb`：继续零 ESC。ASCII 模式本身只替换字符；本轮“ASCII 零 ESC”证据同时设置了 `NO_COLOR=1 TERM=dumb`，不是对 ASCII 独立模式的保证；
- NO_COLOR + xterm：清屏和光标归位保留，但不输出 SGR 颜色。

新增回归测试直接验证环境到 caps 的策略及页面清屏行为；真实 PTY 另行验证输出，避免 bytes.Buffer 没有 ioctl 而造成伪 TTY 测试误判。

## 重拍与前后对照

`evidence/round62-20261212/` 包含 4 个真实结果帧：

1. 用户删除结果，en 80×24 NO_COLOR，真实添加/删除；
2. `result-ok`，Reality `8443→18445`，新端口客户端成功；
3. `result-error`，Reality `8443→18444`，定向 REJECT 后失败回滚，en 40×24；
4. `result-partial`，none/ws `18128→18131`，客户端未验证。

`gates/nocolor-check.json`：4/4 PASS。每份最终帧均有屏幕复位、0 个 SGR 颜色序列、无超行，首个非空行属于当前结果页。`before/` 保存对应 Round61 修复前转录，可直接比较旧页残留。

临时故障规则已删除；Reality 恢复 `49cb9b46…6d64d` / 8443，none/ws 恢复 `6badccfd…84fb` / 18128，Xray active。

## 范围

本轮只重拍 NO_COLOR 的四个代表场景，不声称所有语言、尺寸、页面均已覆盖。Round61 的彩色/ASCII 证据继续有效，Round61 NO_COLOR 仅作缺陷前后对照。原生 RTL、真实 Windows/移动终端、其他高度组合和全拓扑复验仍开放。
