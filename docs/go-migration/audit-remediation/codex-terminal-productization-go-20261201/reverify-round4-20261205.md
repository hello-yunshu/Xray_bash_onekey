# 独立复验步骤（第四阶段）

下列命令假设：在**授权的 Ubuntu 验收主机**（`192.168.3.223`，也可以用任何装得下
Docker 的 Linux）上，从一个**空目录**开始。除 Docker 外不需要本仓库的历史工作区。
每条命令后面给出预期输出，对不上就是复验失败。

产品提交：`516489b634139546d3db4ceec60de4e48c2478e6`
分支：`work/go-hardening-parity-20261119`

## 1. 取源码并确认提交

```bash
git clone --filter=blob:none --no-checkout https://github.com/hello-yunshu/Xray_bash_onekey.git xray-go
cd xray-go
git checkout 516489b634139546d3db4ceec60de4e48c2478e6
git rev-parse HEAD
git log --oneline -5
```

预期：`git rev-parse HEAD` 输出 `516489b634139546d3db4ceec60de4e48c2478e6`，
日志前四条为 `516489b63`、`d67c4a30a`、`09629fed5`、`69f997ca4`。

## 2. 校验证据树（先验哈希，再看内容）

```bash
EVID=docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/business/terminal-round4-20261205
cd "$EVID"
sha256sum -c SHA256SUMS | tail -3
python3 harness/verify_index.py --root . --index evidence-index-round4-20261205.json
```

预期：`sha256sum -c` 全部 `OK`；`verify_index.py` 打印索引文件数与复扫结论，
**复扫 0 命中**（`redactionRescan.clean = true`）。

## 3. 从零构建并比对哈希

```bash
cd /path/to/parent/of/xray-go            # 用干净导出，不用工作树
git -C xray-go archive --format=tar -o /tmp/cand.tar 516489b634139546d3db4ceec60de4e48c2478e6
mkdir -p /tmp/cand-1 /tmp/cand-1-out /tmp/cand-2 /tmp/cand-2-out
tar -xf /tmp/cand.tar -C /tmp/cand-1
tar -xf /tmp/cand.tar -C /tmp/cand-2

for n in 1 2; do
  docker run --rm -v /tmp/cand-$n:/src -v /tmp/cand-$n-out:/out -w /src \
    -e CGO_ENABLED=0 -e GOARCH=amd64 \
    golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 \
    sh -c 'go build -mod=vendor -trimpath -buildvcs=false -o /out/idleleo ./cmd/idleleo &&
           go build -mod=vendor -trimpath -buildvcs=false -o /out/idleleo-recover ./cmd/idleleo-recover'
done
sha256sum /tmp/cand-1-out/idleleo /tmp/cand-1-out/idleleo-recover \
          /tmp/cand-2-out/idleleo /tmp/cand-2-out/idleleo-recover
```

预期（两个目录、两次构建完全一致）：

```
3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a  idleleo
60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739  idleleo-recover
```

同源码同镜像**不同哈希**即为交付失败，请直接打回。

## 4. 起一次性容器跑真实菜单

```bash
docker run -d --name reverify-r4 --privileged --hostname reverify-r4 \
  -v /tmp/cand-1-out/idleleo:/opt/candidate/idleleo:ro idleleo-r3-base:20261204
sleep 8
docker exec reverify-r4 systemctl is-system-running        # 预期 running
docker exec reverify-r4 sha256sum /opt/candidate/idleleo    # 预期 3af6995e…
```

`idleleo-r3-base:20261204` 是本阶段用的一次性基镜像（已预置受管安装与 Xray 监听 443）。
若镜像不存在，见 `evidence/business/terminal-round3-20261204/harness/` 的建镜像说明；
没有该镜像时，第 6 步的业务事务也跑不了，其余步骤不受影响。

## 5. 重跑详情页快捷键关键路径

```bash
cd "$EVID/harness"
for s in verify-users-keys verify-cert-detail-keys verify-input-page-keys verify-zero-write; do
  docker exec reverify-r4 systemctl start xray >/dev/null 2>&1
  python3 r4_shortcuts.py reverify-r4 /tmp/reverify-frames $s
done
```

预期：每个场景逐条打印 `captured <name>.pty.log bytes=…`，最后两条断言
`zero-write identical=True` 与 `input page zero-write identical=True`。

要看画面，用同一个渲染器出 PNG（本机需 `pyte` + `Pillow` 与 macOS 系统字体，
与第三阶段同一格模型）：

```bash
python3 build_frames_r4.py --round4 /tmp/reverify-frames \
  --round3-screens ../terminal-round3-20261204/screens --out /tmp/reverify-out
ls /tmp/reverify-out/screens | wc -l
```

比对重点（三张图足够判定）：

- `flows/users-shortcuts.png` — `?` 之后回到**用户管理**页而不是根级；`L` 之后同一页整页变英文。
- `flows/cert-detail-shortcuts.png` — 只读证书页 `?` 有帮助、`x` 被拒但页面保留、`0` 回到**英文**上级菜单。
- `flows/input-page-shortcuts.png` — 添加用户输入页 `?` 不再被当成用户名；`L` 后正文与页脚**同语**；取消不写配置。

## 6. 重跑业务事务（真实端口切换）

```bash
docker run -d --name reverify-biz --privileged --hostname reverify-biz \
  -v /tmp/cand-1-out/idleleo:/opt/candidate/idleleo:ro idleleo-r3-base:20261204
sleep 8
bash business_capture.sh reverify-biz /tmp/reverify-biz
cat /tmp/reverify-biz/port-cancel-zero-write.txt          # identical=yes
cat /tmp/reverify-biz/listeners-after-port-change.txt     # *:8443 LISTEN + active
cat /tmp/reverify-biz/listeners-after-revert.txt          # *:443  LISTEN + active
python3 -c "import json;d=json.load(open('/tmp/reverify-biz/apply-8443.json'));print(d['realityProbe'])"
```

预期：`identical=yes`；`realityProbe` 为
`ok: vless+reality handshake+request through 127.0.0.1:8443`（回退那份为 `… :443`）；
`status-after-port-change.json` 里 `matchesMetadata: true`、`drift: []`。

## 7. 重跑 CLI 文案检查

脚本第一个参数必须是**容器内**的二进制路径，所以在宿主 shell 里直接传
`/opt/candidate/idleleo` 只会得到 22 个 `rc=127`（本轮首次尝试即如此，作废件见下）。
直接在容器里跑，并把目录先放开给非 root：

```bash
docker cp cli_i18n_check.sh reverify-biz:/tmp/
docker exec reverify-biz sh -c 'mkdir -p /tmp/out && chmod 777 /tmp/out &&
  setpriv --reuid=65534 --regid=65534 --clear-groups \
    bash /tmp/cli_i18n_check.sh /opt/candidate/idleleo /tmp/out'
docker exec reverify-biz cat /tmp/out/cli-i18n-check.txt | head -12
```

`setpriv` 那一步不能省：`stats query requires root` 是非 root 才走到的分支，用
`docker exec reverify-biz bash …`（默认 root）跑，第 20/22 行会变成
`stats --path must be a relative path inside --root (unsafe relative path)`、`rc=2`，
那是另一个校验分支，不是产品回归。

预期：`relay-target/listen-port/private-key-mutual: localized prose, rc=2`；
`unknown flag: --bogus` 仍是英文、`rc=2`；`stats query requires root` 仍是英文、`rc=5`。
对照件有三份：有效结果 `cli-i18n/cli-i18n-check.txt`（26 行）、
首次宿主尝试作废件 `cli-i18n/cli-i18n-check-attempt1-host-rc127.txt`（22 行全 `rc=127`）、
说明 `cli-i18n/README.md`。

## 8. CI

```bash
gh run list --branch work/go-hardening-parity-20261119 --limit 10 \
  --json databaseId,name,event,conclusion,headSha \
  --jq '.[] | select(.headSha=="516489b634139546d3db4ceec60de4e48c2478e6") | "\(.databaseId) \(.event) \(.conclusion) \(.name)"'
```

预期 8 条、全部 `success`：

```
47487518770 push            success Privacy Guard
47487529462 pull_request    success Privacy Guard
47487529455 pull_request    success Go CLI catalog
47487529497 pull_request    success Go preview qualification (NOT FOR RELEASE)
47487529486 pull_request    success Go parity stage gate
47487529482 pull_request    success Go real-root change acceptance (container)
47487529514 pull_request    success Go production parity release qualification
47487529480 pull_request    success Test Install
```

证据提交 `5e23f639200e47a4fd7f436305b071811cb2c210`（`5e23f6392`）也是 8 条全 `success`
（Privacy Guard push 47491044034 / PR 47491058300，其余 47491058265 / 47491058292 /
47491058309 / 47491058512 / 47491058293 / 47491058323）；它是文档+证据提交，不改产品代码，
产品候选仍是 `516489b63`。

## 9. 复验结论怎么写

复验只对**本文件第 1 步取到的那个提交**有效。若哈希、CI 或任一断言对不上，请在结论里
写明命令、预期、实际三项，不要改判定标准去迁就现状。
