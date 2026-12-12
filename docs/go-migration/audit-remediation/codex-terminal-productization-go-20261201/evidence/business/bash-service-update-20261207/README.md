# Bash 服务/日志与只读版本元数据实测（2026-12-07）

## 结论与边界

- **D2-11 服务状态与日志菜单：PASS（本夹具范围）**。Ubuntu `.223` 上使用 `idleleo-e2e:24.04` 隔离容器、冻结 Bash 3.3.6 和真实 Xray 26.11.9，PTY 实际进入 `4 → 1 → 4 → 0 → 0` 查看服务，再进入 `3 → 3` 查看错误日志。菜单首页显示 `Reality`，服务页显示 `xray.service` 与 `Active: active (running)`，错误日志页显示真实事件 `Xray 26.11.9 started`。
- **D2-06 Bash 端口变更与恢复：PASS（本隔离 Reality 夹具范围）**。实际通过 Bash 菜单将端口从 443 改为 8443，再恢复为 443。每一步均保存 PTY 记录、监听 socket、服务状态和 Xray 配置测试；变更后监听 `*:8443`，恢复后监听 `*:443`。真实 Xray Reality 客户端分别连接 8443 与恢复后的 443，经 SOCKS 代理访问外部 HTTP 目标，均收到 HTTP 301 / 167 字节，详见 `logs/port-data-plane.json` 与两份 `client-*.log`。
- **操作后的真实客户端回归通过**：使用真实 Xray 26.11.9 Reality 客户端经本地 SOCKS 访问外部 HTTP 目标，得到 HTTP 301 / 167 字节，证明只读元数据检查后 Reality 服务仍可用。证据见 `logs/client-after-update-check.json` 和 `logs/client.log`。
- **D2-13 Bash 更新检查/应用同任务：仍未通过**。只调用生产 `read_version` 元数据读取函数（`_TEST_MODE=1`），不进入更新菜单、不下载/替换、不应用更新。返回码 0、跟踪文件 SHA-256 前后无差异、服务 active、Xray 配置测试 `Configuration OK`；但上游 Xray 在线版本 `26.10.31` 低于夹具当前 `26.11.9`，这是发现项。没有实测更新菜单/更新渠道/应用，因此只能记 PARTIAL。
- Reality/raw 配置没有 TLS 证书；Nginx 不在此夹具中安装，本证据不涉及 D2-14。无宿主机端口映射；容器已销毁。

## 夹具修正记录

第一次夹具配置将标准 Reality 的 `transport_mode` 错写成 `Reality`（冻结 Bash 约定应为 `None`），造成首页错误显示“未安装”，且一次客户端试探未建立有效连接。修正该测试夹具字段后重新执行；本目录的 PTY、客户端、Xray 与元数据记录均来自修正后的完整复跑。错误夹具的结果不计作产品缺陷或通过。

端口测试另有两次无效的夹具尝试，分别保存在 `attempts/fixture-without-info/`（缺少 Bash 生成分享链接所需的 info 文件，切换未生效）和 `attempts/wrong-inbound-tag/`（测试 inbound tag 不符合冻结脚本选择器）。两者均明确排除在 D2-06 判定之外；当前 D2-06 结论只基于之后修正夹具并完整通过的 PTY、listener、config-test 和双端口客户端证据。

## 核验对象

- 镜像 ID：`sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a`（见 `container-image.txt`）。
- Bash 安装源码 SHA-256：`a8e4d850da40295303785d17bc3ee629574932b56aef9ae3905baf4e6797358c`。
- Xray 26.11.9 二进制 SHA-256：`e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`。
- `run.json` 汇总观察值；`logs/` 保存版本读取、文件哈希、服务状态、Xray 配置测试、监听状态及客户端原始运行记录；`pty/*.screen.log` 为可读终端画面，`pty/*.pty.log.gz` 为原始 PTY 字节流压缩件。
- `run_fixture_inside.sh` 为复验脚本，操作仅限隔离容器，不会写入 Docker 主机服务或生产环境。
