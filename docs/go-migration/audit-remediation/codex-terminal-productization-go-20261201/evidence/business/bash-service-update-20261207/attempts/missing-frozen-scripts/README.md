# 不计入产品判定的 Bash 用户增删夹具尝试

隔离 Ubuntu Docker 运行在进入增删用户动作前停止：夹具只复制了冻结 `install.sh`，遗漏 `scripts/auto_update.sh` 与 `scripts/ssl_update.sh`，runner 在收集只读版本元数据的文件哈希时因文件缺失退出。未进入任何写入操作，未进行客户端探测，不作为产品行为判定。日志保留于 `logs/runner.log`；修补夹具后将使用全新容器复跑。
