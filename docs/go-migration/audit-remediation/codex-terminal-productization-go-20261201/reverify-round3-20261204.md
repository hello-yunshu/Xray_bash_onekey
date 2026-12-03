# 复验手册（第三阶段，直接在 `ubuntu@192.168.3.223` 上执行）

目标：业主不依赖本轮任何自述，在一个独立目录里把三件事重新算一遍——**二进制哈希**、**证据树完整性**、**关键业务路径**。

约定：
- `REPO` = 仓库路径（本机或独立克隆），`EV` = 证据目录
- `EV="$REPO/docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/business/terminal-round3-20261204"`
- 期望值（三处独立来源一致：`candidate-round3-20261204.json`、`evidence-index-round3-20261204.json` 的 `candidate` 段、本页）：`idleleo` = `5d2f27ce573d05e8acc8274cdda44ab6c9a6333b50d0d234cf96db992e091c9a`（18,064,426 字节），`idleleo-recover` = `60a5accf141405bd88169270277238693f27c040bb72900f4b5efe4e1faf0739`（8,535,910 字节）

## 1. 校验已冻结二进制

```bash
sha256sum ~/r3-freeze7/out/idleleo ~/r3-freeze7/out/idleleo-recover \
          ~/r3-freeze7b/out/idleleo ~/r3-freeze7b/out/idleleo-recover
```

四行里应只有两个不同值（两份独立构建 × 两个二进制），分别等于上面的期望值；同一二进制的两份构建必须**逐字节相同**。

> 旧目录的哈希不同是正常的：`~/r3-freeze*` 中 `3`=`b2fdff85…`、`4`=`6eaffcca…`、`5`/`5b`=`ccf4154c…`、`6`=`0539f315…`，都属于被取代的候选，见 `candidate-round3-20261204.json` 的 `superseded`。

## 2. 从产品提交重新构建（不复用任何已有产物）

```bash
cd ~/r3-verify
rm -rf src out && mkdir -p src out
# 方式 A：从仓库取精确提交
git -C "$REPO" archive 3acfc620692a8e38d0c4458a0e1fee1d27fd357f | tar -x -C src
# 方式 B：从 GitHub 取同一提交
# curl -L https://github.com/hello-yunshu/Xray_bash_onekey/archive/3acfc620692a8e38d0c4458a0e1fee1d27fd357f.tar.gz | tar -xz --strip-components=1 -C src
# 完整导出约 2 GB（仓库内 tests/ 占 2.1 GB 且不参与构建）；只想快验可加路径限制：
# git -C "$REPO" archive 3acfc6206 -- . ':(exclude)tests' | tar -x -C src

docker run --rm \
  -v "$PWD/src:/src:ro" -v "$PWD/out:/out" -w /src \
  -e CGO_ENABLED=0 -e GOARCH=amd64 \
  golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 \
  sh -c 'go build -mod=vendor -trimpath -buildvcs=false -o /out/idleleo ./cmd/idleleo &&
         go build -mod=vendor -trimpath -buildvcs=false -o /out/idleleo-recover ./cmd/idleleo-recover &&
         go version'

sha256sum out/idleleo out/idleleo-recover
docker run --rm -v "$PWD/out:/out:ro" golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 \
  sh -c 'go version -m /out/idleleo; go version -m /out/idleleo-recover'
```

期望：`sha256sum` 与第 1 步一致；`go version -m` 显示 `go1.27.4`、`CGO_ENABLED=0`、`GOARCH=amd64`、`-trimpath=true`。

## 3. 校验证据树（哈希 + 未新增文件）

```bash
cd "$EV"
python3 harness/verify_index.py --root . \
  --index ../../../evidence-index-round3-20261204.json
```

期望最后一行：`RESULT: evidence tree matches its index`。

## 4. 复扫凭据（索引里的脱敏结论不是自述，是重算）

```bash
cd "$EV"
python3 harness/index_round3.py --root . \
  --out /tmp/r3-rescan.json --meta ../../../candidate-round3-20261204.json
```

期望：`rescanHits=0`。规则覆盖 UUID、未脱敏 `vless://`、`pbk=`、`sid=`、`shortIds` 数组、`shareUri` JSON、私钥 PEM。若出现命中，命令以退出码 1 结束。

## 5. 重跑关键业务路径（一次性容器，不碰宿主服务）

```bash
# 起一个干净的一次性容器，只挂只读候选
docker rm -f r3-recheck 2>/dev/null
docker run -d --name r3-recheck --privileged --network bridge \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -v ~/r3-freeze7/out/idleleo:/opt/candidate/idleleo:ro \
  idleleo-r3-base:20261204 sleep infinity

# 端口预览 + 取消（零写入）
python3 "$EV/harness/r3_capture.py" r3-recheck /tmp/r3-out port-preview
sha256sum /etc/idleleo/conf/xray/config.json   # 容器内
docker exec r3-recheck sha256sum /etc/idleleo/conf/xray/config.json   # 取消前后应一致

# 端口真改（443 → 8443）并看结果页探针
python3 "$EV/harness/r3_capture.py" r3-recheck /tmp/r3-out port-apply
docker exec r3-recheck bash -lc 'ss -ltnp | grep 8443; systemctl is-active xray'

# 回退（与菜单内部拼装完全相同的参数）
docker exec r3-recheck /opt/candidate/idleleo --lang en \
  xray config edit --public-port 443 --port 443 --yes --json --container \
  | grep -o '"realityProbe": "[^"]*"'

# 还原屏幕
python3 "$EV/harness/build_frames.py" --round3 /tmp/r3-out \
  --round2 "$EV/../terminal-round2-20261203/phase-h/pty" --out /tmp/r3-out
```

期望：取消后 sha 不变；`port-apply` 结果页出现四行 `✓`（提交/校验/服务/客户端）；`ss` 显示 `*:8443`、`xray active`；回退探针含 `ok: vless+reality handshake+request through 127.0.0.1:443`。

## 6. 重跑静态门禁

```bash
cd "$REPO"
python3 i18n/tools/check_go_user_messages.py     # 期望 Go user-message source scan passed
python3 i18n/tools/check_go_i18n_workflow.py     # 期望 workflow secret boundary and pins validated
python3 - <<'EOF'
import json
cat = json.load(open('internal/i18n/catalog.json'))['messages']
keys = json.load(open('i18n/go/catalog_keys.json'))['keys']
print(len(cat), len(keys), keys == sorted(keys), set(cat) == set(keys))
EOF
```

期望：两个门禁通过；`624 624 True True`。

## 7. 对照参考图看帧

```bash
open "$EV/screens"        # 36 张真实帧
open "$EV/before-after"   # 6 张改前/改后
open "$REPO/docs/go-migration/audit-remediation/codex-terminal-productization-20261129/design-reference-layered/idleleo_refined_png"
```

逐维度观察结论见 `reference-comparison-round3-20261204.md`；最终视觉裁定权在业主。

## 8. 清理

```bash
docker rm -f r3-recheck
rm -rf /tmp/r3-out /tmp/r3-rescan.json
```

`~/r3-verify` 可保留，便于重复第 2 步。
