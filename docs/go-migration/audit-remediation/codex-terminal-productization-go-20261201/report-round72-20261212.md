# Round72：真实双节点 Reality balance、菜单删加重装与 Nginx 事务修复

日期：2026-12-12。产品修复 `998ddaf85`，gofmt 修复 `ab5620bdb`。最终逻辑候选 r72b SHA-256 `c6880d2678bac5a487aeb06677aa7fa813b0ebb57472fa570efefe581d48d8d4`；该哈希构建于 gofmt 前，唯一后续差异是 `deploy.go` 一个字段对齐空格，最终二进制需在证据提交前重建绑定。

**结论：真实 Docker 双节点、真实 Nginx/Xray/Reality 客户端、secondary 停机与恢复、未知 SNI/明文隔离，以及菜单删除/重加 secondary 均在测试范围内通过。首次 primary 安装暴露的 Nginx 同版本修复缺陷已修复并补事务恢复。完整 Goal 仍 NO_GO / OPEN。**

## 一、真实安装与数据面

环境为 `.223` 上独立 Docker 网段 `172.30.72.0/24` 的两个一次性 privileged/systemd 容器：

- primary `172.30.72.11`：正式 `xray install --mode reality-balance --role primary`，Nginx `0.0.0.0:8443`，Xray `*:9443`，secondary fragment `172.30.72.12:10444`。
- secondary `172.30.72.12`：正式 `xray install --mode reality-balance --role secondary --port 10444`，Xray active/enabled，不安装 Nginx。
- 两端使用同一测试 UUID、Reality 密钥对、shortId、SNI 与 target；客户端是第三个真实 Xray 进程，SOCKS 入口位于 primary 容器，经 Nginx 发起 VLESS/Reality 请求。

结果：

1. 初始真实请求 HTTP 200；随后 12/12 成功。按实际 `accepted tcp:` 计数，primary 8→14、secondary 5→11，证明两个后端都承载真实 Reality 业务，而不是只完成 TLS 握手。
2. 停止 secondary Xray 后 8/8 成功，primary 14→22，secondary 保持 11；primary 吸收故障流量。
3. 恢复 secondary 后首个请求即回到 secondary（11→12）；补测 6/6 HTTP 200，primary 22→25、secondary 12→15。
4. 3 次错误 SNI 均收到 TLS unrecognized name/alert 112；明文 HTTP 得到 Nginx 400/248 字节。随后两端 accepted TCP 计数均不增长，未穿透到 Reality 后端。
5. 通过真实菜单 `3→B→3→1→2→1` 删除经编号核对的 `172.30.72.12:10444`，结果为 backends=1、changed=true；再经 `3→B→2→1` 输入 host、port、weight=50 并确认，结果 backends=2、changed=true。9 个 PTY 阶段完整留存。
6. 重加后 8/8 请求成功，primary 25→30、secondary 15→18，`nginx -t` 成功，三服务 active；`status --json` 为 `matchesMetadata=true`、`drift=[]`。

详细计数和边界见 [数据面汇总](evidence/round72-20261212/gates/dataplane-verified.json)。这不是公网双 VPS、DNS、公共 CA 或生产网络验收。

## 二、安装缺陷与修复

首次 primary 安装在复用同版本 Nginx 时失败：

```text
open() "/etc/idleleo/conf/nginx/03-isolate.conf" failed
nginx.conf.repair test failed
```

根因是 same-build repair 会重写 main config 并执行 `nginx -t`，但缺少首次安装路径中的 stream include 占位创建；当 `/etc/idleleo/conf/nginx` 不存在时必然失败。

修复包含三层：

1. `ensureStreamIncludePlaceholders` 在首次安装和 same-build repair 的配置测试前创建缺失的 `00-xray.conf`、`03-isolate.conf`，不覆盖已有 fragment，不用于 relay/http 模式。
2. `InstallSpec.DeferService` 让节点部署在真实 site fragments 写入前只 daemon-reload/enable，不提前 start/restart/reload；最终仍由 `nginx.Finalize` 在完整配置、权限和 `nginx -t` 后启动或 reload。`NoService` 仍禁止全部服务管理器调用；relay 不延迟。
3. 在 Xray 事务快照前保存可能被 same-build repair 改写的 Nginx main/unit，纳入同一内存回滚和持久 journal。后续 Xray 校验或提交失败时，fragments、main、unit 均按快照恢复；回滚失败仍进入既有 RECOVERY_REQUIRED，不伪装成功。

回归覆盖：占位先于 `nginx -t`、deferred 不执行 start/restart/reload、NoService 零服务调用、Xray 校验失败恢复 pre-repair main/unit。全仓 `go test ./...`、`go vet ./...`、host/runtime/change/cli/deploy/nginx race 通过；r72b 构建成功。`998ddaf85` 的 parity stage 因 gofmt 失败，`ab5620bdb` 仅修正对齐；最终 CI 以该 HEAD 实时结果为准。

## 三、视觉与产品可达性

独立 QA 对 18 个契约 ID 实际目视 11 张：7 PASS、4 PARTIAL、0 FAIL；home-healthy、home-narrow、home-new、home-fault、remove-preview、result-ok、home-en 共 7 张仍被图片工具拦截，未猜评。`users` U 键已核实为真实 UUID 修改事务，关闭“只读查看”疑问。详见 [Round72 视觉记录](visual-review-round72.json)。

首次安装菜单仍只有 direct Reality 与 TLS XHTTP。reality-balance primary/secondary 部署目前使用正式 CLI flags；本轮没有临时设计密钥同步或加入码系统。菜单已覆盖该拓扑常用的后端 list/add/remove，但“首次部署无需理解底层参数”不能据此判为完全关闭。

## 四、证据入口

- [primary 成功安装 JSON](evidence/round72-20261212/cli/primary-install-r2.json)
- [secondary 成功安装 JSON](evidence/round72-20261212/cli/secondary-install.json)
- [菜单删除结果](evidence/round72-20261212/gates/04-remove-result.pty.txt)
- [菜单重加结果](evidence/round72-20261212/gates/09-add-result.pty.txt)
- [最终状态与后端列表](evidence/round72-20261212/gates/live-state-after-menu.txt)
- [最终 Go 门禁日志](evidence/round72-20261212/logs/go-final-r7.log)
- [Round71 报告](report-round71-20261212.md)

未合并 main、未打 tag、未发布、未操作生产 VPS。
