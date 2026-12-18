# 不计入产品判定的 Bash 端口夹具尝试

这次完整菜单尝试的真实 Bash 界面报告端口修改完成，但 after-action 实测仍是 443：安装配置变成 8443，Xray 配置监听 443，8443 客户端失败，恢复回 443 后客户端 HTTP 301 / 167 字节。检查夹具发现 Reality inbound tag 错写为 `front`，而冻结 Bash `modify_inbound_port` 明确更新 `VLESS-Reality-in`。因此这是夹具不匹配导致的无效试验，不能当作有效产品失败或通过，也不用于改写 D2-06。

`fixture-without-info/` 保留更早一次缺少 `/etc/idleleo/info/` 文件的尝试；`wrong-inbound-tag/` 保留补目录后但 tag 仍错误的第二次尝试。下一轮夹具会同时补齐 info 文件和标准 Reality inbound tag。

两次都在 Ubuntu `.223` 的一次性 `idleleo-e2e:24.04` Docker 内进行，无宿主机端口映射；容器和临时脚本在证据回拉后销毁。
