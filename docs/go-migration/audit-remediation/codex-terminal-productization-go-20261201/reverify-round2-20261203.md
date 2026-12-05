# 最小独立复验包（交给 Codex 在同一台 Ubuntu 上执行）

主机：`ubuntu@192.168.3.223`（Ubuntu 24.04，systemd 可用，docker 可用）。以下命令都按**独立目录**写，不读 `~/xray-go-work/repo` 的工作树，也不依赖我在 `/opt` 里留下的任何东西。

## 0. 冻结值

| 项 | 值 |
| --- | --- |
| 产品源码 | `3e45358f4530143769224897a56184275bdef7e4`（分支 `work/go-hardening-parity-20261119`） |
| 交付 HEAD | `673546ca9c9222d9f854bc2f9e18b01f533a6688` |
| 候选 `idleleo` | `3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7`（17,977,490 B） |
| 候选 `idleleo-recover` | `f3f2480ace8e936f6c7a8f378a50e469efdbf89c55152e5177df066995843449`（8,536,014 B） |
| 工具链 | `golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`，`GOARCH=amd64`，`CGO_ENABLED=0`，`-mod=vendor`，`-trimpath` |
| 运行镜像 | 仓库内 `tests/e2e-diff/image/Dockerfile`（base `ubuntu:24.04@sha256:fe815609…`），本机已构建为 `idleleo-e2e:24.04` = `sha256:671198e1d3a2bf12e1123b582d1ae621b12221bc879b3326c9b752b572ccaa4a` |
| Xray 二进制（测试用） | `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` |
| Nginx 预置包目录 | `~/.cache/xray-audit/nginx/2026.10.15.7679`（3 文件，8.9 MB，`tar --sort=name --mtime=@0` 归一后 `9becbd4a70ec74655759231006c01d92da6f84dd5ee092b1e3b4d61288758c48`） |

## 1. 校验提交、工具链与构建（约 3 分钟）

```bash
ssh ubuntu@192.168.3.223
set -e
WORK=$HOME/codex-accept-$(date +%Y%m%d)      # Codex 可换成任意独立目录
mkdir -p "$WORK/out"

# 1.1 从远端取源码（不碰 ~/xray-go-work/repo 的工作树）
git clone -q --no-checkout https://github.com/hello-yunshu/Xray_bash_onekey.git "$WORK/repo"
cd "$WORK/repo"
git checkout -q 3e45358f4530143769224897a56184275bdef7e4
git rev-parse HEAD                          # 期望 3e45358f4530143769224897a56184275bdef7e4
git status --porcelain | wc -l              # 期望 0（干净树）

# 1.2 构建（注意 safe.directory：容器内 root 读宿主 uid 的 .git 会触发 dubious ownership）
docker run --rm \
  -v "$PWD:/src:ro" -v "$WORK/out:/out" -w /src \
  golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 \
  sh -c 'git config --global --add safe.directory /src &&
         CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo ./cmd/idleleo &&
         CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo-recover ./cmd/idleleo-recover'

# 1.3 期望完全一致
sha256sum "$WORK"/out/*
# 3c6e02260510264d06cc3de69bd0e869114c337adbaf73d33d192753b001a8f7  idleleo
# f3f2480ace8e936f6c7a8f378a50e469efdbf89c55152e5177df066995843449  idleleo-recover

# 1.4 构建溯源
docker run --rm -v "$WORK/out:/out:ro" --entrypoint sh \
  golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 \
  -c 'go version -m /out/idleleo | grep -E "vcs|CGO|GOARCH|trimpath"'
# vcs.revision=3e45358f4530143769224897a56184275bdef7e4, vcs.modified=false,
# GOARCH=amd64, CGO_ENABLED=0, -trimpath=true
```

**哈希语义（容易踩坑，已在本次实测确认）**

| 构建来源 | 是否带 VCS 戳 | `idleleo` 哈希 |
| --- | --- | --- |
| `3e45358f4` | 带（默认） | `3c6e0226…` ← 冻结候选 |
| `673546ca9` | 带 | `c8476451…`（**不同**，只因 `vcs.revision`/`vcs.time` 被嵌进二进制） |
| `3e45358f4` | `-buildvcs=false` | `8f111d6b…` |
| `673546ca9` | `-buildvcs=false` | `8f111d6b…`（与上一行相同） |

即：`3e45358f4..673546ca9` 之间产品源码零差异（唯一非文档改动是 `.github/test/test_color_output.py`），两个提交的差异对二进制只有一个影响——嵌入的 revision 字符串。所以**复现冻结哈希必须在 `3e45358f4` 上构建**；若在 `673546ca9` 上构建，请用 `-buildvcs=false` 并对比 `8f111d6b…`。

## 2. 容器与挂载约定（复验入口的前置）

每一轮都在**一次性容器**里跑，宿主只读挂载候选与证据目录：

```bash
ROOT=$WORK/repo            # 或你自己的检出（只需 tests/ 下的 xray 缓存与 Dockerfile）
BIN=$WORK/out/idleleo
EVID=$WORK/evidence/phase-x
IMAGE=idleleo-e2e:24.04    # 若本机没有：docker build -f "$WORK/repo/tests/e2e-diff/image/Dockerfile" -t idleleo-e2e:24.04 "$WORK/repo/tests/e2e-diff/image"
XRAY=$HOME/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray   # 见下表，唯一的历史路径依赖
NAME=codex-r2-$(date +%s)

docker run -d --name "$NAME" --privileged --cgroupns=host \
  -v "$BIN:/opt/candidate/idleleo:ro" \
  -v "$XRAY:/opt/xray/xray:ro" \
  -v "$HOME/.cache/xray-audit/nginx/2026.10.15.7679:/seed/nginx:ro" \
  -v "$EVID:/evid" \
  -e IDLELEO_NGINX_CACHE=/seed/nginx \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  "$IMAGE"
docker exec "$NAME" sha256sum /opt/candidate/idleleo      # 必须先等于 3c6e0226…
```

| 挂载 | 作用 | 是否可换 |
| --- | --- | --- |
| `$BIN:/opt/candidate/idleleo:ro` | 被测候选，**从不**挂到 `/usr/bin/idleleo` | 可换成你自己构建的候选 |
| `$XRAY:/opt/xray/xray:ro` | 真实 Xray 核心（数据面） | 可换成上游同版本二进制，改完请记录哈希 |
| `nginx cache:/seed/nginx:ro` | Nginx 定制包缓存 | 可换，需同 `versions.json` |
| `$EVID:/evid` | 证据落盘 | 建议独立于我的目录 |

`--privileged` 与 `IDLELEO_ALLOW_SYSTEM_WRITES` 只在此一次性容器内允许；所有会改写 `/usr/bin/idleleo`、`/usr/local/bin/xray`、systemd unit 的动作都只发生在容器内，容器退出即 `docker rm -f`。

> 唯一的历史路径依赖是测试用 Xray 二进制所在目录（`~/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray`）。它是仓库的测试缓存，不在 Git 里。**建议先复制到你的独立目录**：`cp` 后按 §0 的 `e87bce58…` 校验，再挂载副本，这样整个复验与旧目录彻底解耦。

## 3. 最小复验集合（五组，按价值排序）

入口脚本在仓库内已提交：`docs/go-migration/audit-remediation/codex-terminal-productization-go-20261201/evidence/business/terminal-round2-20261203/run_phase_{a,bcd,ef,g,h}.sh`，`*_inside.sh` 与 `*.py` 同目录。宿主侧统一支持 `PHASE_BIN` 与 `IDLELEO_PHASE02_IMAGE` 覆盖。

### 3.1 迁移接管与回滚（Phase A，15 断言，约 4 分钟）

```bash
PHASE_BIN=$BIN bash .../run_phase_a.sh
```
断言点：旧 Bash 安装被识别 → `bridge prepare/validate/activate` → 状态机落 `COMMITTED`；回滚路径回到 `ROLLED_BACK` 且旧入口恢复可服务；两条路径都要有真实 Xray 起停与客户端探测，不能只看 journal JSON。原始证据：`phase-a/pty/ladder-{prepare,validate,rollback}.pty.log`。

### 3.2 传输/端口编辑后用户保留 + 客户端复验（Phase B/C/D，27 断言，约 6 分钟）

```bash
PHASE_BIN=$BIN bash .../run_phase_bcd.sh
```
断言点：`config edit` 改端口/传输后，**live 配置里的既有 VLESS 用户仍在**（UUID 与 email 不变）；旧端口停、新端口起；用分享链接起客户端在新端口取到流量；端口被占用与保留端口（9443）两条失败路径都不落配置。

### 3.3 真实 ACME 续期 + 服务 reload（Phase G，33 断言，约 8 分钟）

```bash
PHASE_BIN=$BIN bash .../run_phase_g.sh
```
这套用 Pebble 侧车做**真实** ACME：钉住 `172.31.240.0/24`，先起 node 再起 pebble 并 `--add-host node.local:172.31.240.10`，`PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0`（**故意不设** `PEBBLE_VA_ALWAYS_VALID`，否则等于假验证）。断言点：`state=due` 的 dry-run 不动证书 → 菜单触发续期后指纹/序列号/签发者都变（`1740B4C8…`→`5134C678…`，issuer 变 `CN = Pebble Intermediate CA`）→ 服务重启（`ActiveEnterTimestamp` 变化）→ `openssl s_client -CAfile /tmp/pebble-root.pem -verify_return_error` 返回 `Verify return code: 0 (ok)` → 客户端仍通 → 未到期再跑不改证书不重启 → CA 不可达时证书保留且写 `etc/idleleo/alerts/cert-renew.json`。

### 3.4 GeoData/组件更新 + 零写入 + 关键错误（Phase E/F，18 断言，约 4 分钟）

```bash
PHASE_BIN=$BIN bash .../run_phase_ef.sh
```
断言点：manifest 校验通过才 `Apply`，退出码 3/4/5/6/10 各自可复现；备份落在 `etc/idleleo/backup/<component>-<ver>-<nano>`；取消 / EOF / Ctrl-C 三条路径**配置前后字节一致**（比对 `sha256` 与 mtime）；GeoData 更新后 Xray 实际用上新文件（看数据面，不只看文件时间）。

### 3.5 18 屏映射与显示（Phase H，48 断言，37 张图，约 6 分钟）

```bash
PHASE_BIN=$BIN bash .../run_phase_h.sh
```
断言点：每屏一次真实 PTY（`pty_capture.py` 先脱敏 UUID/URI/邮箱）+ `png_cell_check.py` 逐格校验（`captures=37, failures=0`）。

## 4. 定向重截（不想跑整套 Phase H 时）

四张最有信息量的屏，单独重截即可，全部在同一个容器内：

```bash
# 证书状态页（缺陷 P3：状态追加 + 重复页脚）
python3 /evid/pty_capture.py --bin /opt/candidate/idleleo --root / --lang en \
  --cols 80 --rows 24 --inputs $'4\n1' --settle 6 --outdir /evid/pty --name cert-status-80x24

# 120 列首页（是否有两栏）
python3 /evid/pty_capture.py --bin /opt/candidate/idleleo --root / --lang en \
  --cols 120 --rows 40 --inputs $'0' --settle 3 --outdir /evid/pty --name home-responsive-120x40

# 40×24 ASCII 降级
python3 /evid/pty_capture.py --bin /opt/candidate/idleleo --root / --lang en --ascii \
  --cols 40 --rows 24 --inputs $'0' --settle 3 --outdir /evid/pty --name home-ascii-40x24

# 波斯语（真实产品输出，逻辑序）
python3 /evid/pty_capture.py --bin /opt/candidate/idleleo --root / --lang fa \
  --cols 80 --rows 24 --inputs $'0' --settle 3 --outdir /evid/pty --name home-fa-80x24
```

渲染与逐格校验（宿主机 venv，`pip install pyte pillow` 即可）：

```bash
python3 pty_render.py --input /evid/pty/cert-status-80x24.pty.log --cols 80 --rows 24 \
  --outdir /evid/pty --name cert-status-80x24 --font-size 16
python3 png_cell_check.py --dir /evid/pty --out /evid/png-backgrounds.json
```

**RTL 的边界**：上面 `home-fa` 拿到的是产品真实输出，但终端不做双向重排，它只能证明"字形不重叠、不截断、无 ZWNJ 截断"。真正的 RTL 视觉结论必须在支持 bidi 的终端上做；我提交的 `fa-rtl-reference-home.png` / `fa-rtl-reference-result.png` 是 libraqm 参考图（文件名与图内均标注 reference），**不能**当作产品证据。

## 5. 产出要求（你的，不是我的）

请自行产出并保留：每组的 `*-run.log`（含 rc）、脱敏后的 `.pty.log`、截图 PNG、以及一份中文摘要（候选哈希、每组断言数与失败项、与我这套证据的差异）。我的证据目录 `…/terminal-round2-20261203/` 仅作对照：**它不能替代你的独立执行**，尤其不能替代你自己跑出来的 `probe`、ACME 指纹变化和回滚后配置比对。

## 6. 清理

```bash
docker rm -f "$NAME"
# 需要保留证据就留着 $EVID；不需要时整目录删除，容器内的 /usr/bin/idleleo 等改写随容器一起消失
```
