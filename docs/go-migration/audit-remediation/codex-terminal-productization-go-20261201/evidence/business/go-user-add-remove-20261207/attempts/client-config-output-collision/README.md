# 非验收尝试：客户端配置与调试摘要共用输出文件

该 runner 将生成的 Xray 客户端 JSON 和 Python 诊断摘要重定向到同一路径，导致客户端没有创建 SOCKS listener，curl 得到 HTTP 000 / curl 7。PTY 菜单增删实际完成，但没有有效数据面结果。修正 runner 后的新容器复跑见本目录根证据；此项不是产品失败。
