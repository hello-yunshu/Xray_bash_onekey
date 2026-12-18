# RTL（波斯语）真实终端观察 · 2026-12-05

## 环境（可复算）

| 项 | 值 |
| --- | --- |
| 主机 | `192.168.3.223`（Ubuntu，kernel 7.0.0-44-generic） |
| 容器 | `rtl-final`（一次性，`--privileged`，挂载候选 `idleleo` 只读） |
| X 服务 | `Xvfb` `2:21.1.12-1ubuntu1.9`，`-screen 0 1100x760x24` |
| 终端 | `mlterm` `3.9.3-1build2`，`-g 90x30`，默认字体（fontconfig monospace → `Noto Mono`） |
| 阿拉伯字体 | `fonts-noto-core` `20201225-2`：`Noto Naskh Arabic`、`Noto Sans Arabic`、`Noto Kufi Arabic`、`Noto Nastaliq Urdu`；`fc-match :lang=fa` → `Noto Kufi Arabic` |
| 候选 | `idleleo` `3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a`（本阶段最终二进制） |
| 语言 | `--lang fa` |

mlterm 这一版自带 BiDi/OTL 排版（help 里 `-C/--ctl : use complex text layouting [true]`），
所以下面看到的重排与连字是终端做的，不是产品做的。

## 四张帧

| 文件 | 内容 |
| --- | --- |
| `frame-fa-home.png` | 波斯语首页（交互菜单） |
| `frame-fa-users.png` | 波斯语用户管理页（pty 首键 `2`） |
| `frame-fa-help.png` | 波斯语帮助输出（stdin 非 tty，等价于手机 console 走 CLI 的路径） |
| `frame-en-home.png` | 同一终端、同一几何、英文首页——对照组 |

## 观察（可对着图逐条核）

**文本层面：通过。** 波斯语字母正确连写（初始/中间/末尾形），词序在行内按 RTL 排列，
数字与拉丁词（`443`、`Xray`、`Nginx`、`xray cert status|issue|renew|clear`、`0.2.0-phase04`）
作为 LTR 片段被正确嵌入。六语里波斯语是最容易被渲染成豆腐块的一种，本轮没有出现。

**布局层面：未达设计预期，记 OPEN。** 产品按 LTR 计算版面，终端按 RTL 重排文本，两套
假设叠在一起：

1. 快捷键行 `0  بازگشت · ?  راهنما · L  تغییر زبان`：键位字符（`0`、`?`、`L`）落到各自
   波斯语标签的**左侧**，扫描方向变成"先读标签再读键"。英文对照帧里键位在标签左侧是
   "键 → 标签"，波斯语里同样的物理位置读起来是"标签 → 键"，语义反转。
2. 输入提示 `یک گزینه انتخاب کنید ›` 的箭头 `›` 落在**行首左侧**，指向与阅读方向相反。
3. 卡片与分隔线按 LTR 锚定：页脚快捷栏的底色块只覆盖右半屏（从 x≈420 起），上方横线从
   第 0 列起，页面重心右倾，视觉不平衡。
4. 列表项 `1   فهرست کاربران` 的数字在右、标签在其左——按 RTL 阅读顺序是对的，但与英文帧的
   "数字在左"形成镜像，说明数字列没有随方向整体镜像。

**结论**：文本可读、可用；版面没有做 RTL 镜像。要不要镜像属于设计决策，交负责人裁定
（见账本 E 段与报告“需负责人裁定”章节）。本阶段不改产品版面，也不把终端行为算作产品通过。

## 已尝试但未采用的环境（失败记录）

| 尝试 | 结果 | 处理 |
| --- | --- | --- |
| `mlterm -d :99 -s 14 -e /opt/candidate/idleleo --lang fa` | 窗口只显示 root shell。`-s` 与该版 mlterm 的选项表冲突（字号是 `--deffont`/`--point`，没有 `-s`），`--lang` 又被 mlterm 自己的 getopt 抢走 | 改用包装脚本 `run-fa.sh`，`mlterm -e <脚本>`；并把 `--lang` 关在脚本里 |
| `mlterm ... -e sh -c "(printf '2\n'; sleep 60) | idleleo --lang fa"` | 菜单没出来：stdin 是管道，产品判定为非 tty，走 CLI 帮助分支 | 这条路径本身留作 `frame-fa-help.png`（非 tty 的真实表现）；交互页改用 `-# "2\n"` 让 pty 收到的首键是 `2` |
| 首轮 `rtl-probe` 容器（挂的是被取代候选 `9d64800c…`） | 采集可用但与最终二进制不同源 | 弃用该容器产物，改用 `rtl-final`（挂 `3af6995e…`）重采；两轮都在一次性容器里 |
| `import -window root` 在 1000x700 下抓成 2774 字节空白 | Xvfb 起来前就截图 | 增加 `sleep 2` 等 X 服务就绪，并在截图前确认 `xwininfo -root -children` 里有 `mlterm` 窗口 |

## 未覆盖

- Windows Terminal / ConPTY：见账本 E 段（`.87` 可达但无可用凭据）。
- 移动端终端：`.17` 上的 Android 设备无终端客户端，且候选是 linux/amd64。见账本 E 段。
- 其它 RTL 语言：产品只发波斯语一种 RTL 语言，未另造。
