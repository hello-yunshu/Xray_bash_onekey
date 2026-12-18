# CLI 文案证据：一次失败尝试 + 一次真实重跑

本目录只放真实执行产物，没有手写预期值。两份文件要合起来读。

## 文件

| 文件 | 说明 | SHA-256 |
| --- | --- | --- |
| `cli-i18n-check.txt` | **有效证据**：容器 `idleleo-r4f` 内以非 root 身份跑完 26 个采样 | `700b45575e08076788c42b0d7f519213977330bca7cb229ae8ded6d80ec47429` |
| `cli-i18n-check-attempt1-host-rc127.txt` | 首次尝试，**全部 `rc=127`，无效**，保留以示失败 | `aca173988e2685a6e7230e858987b917f1133d2f959875ee5aaab9d06ec55f08` |

## 首次尝试为何作废

脚本第一个参数是二进制路径，本轮的容器内路径是 `/opt/candidate/idleleo`。
第一次在 Ubuntu 宿主 shell 里直接调用（`~/r4-cli2/`），宿主机上不存在该路径，
于是 22 个采样全是 `line 23: /opt/candidate/idleleo: No such file or directory`、
`rc=127`。文件末尾那段 `# expected` 是脚本自带的期望说明，不是执行结果，
因此那一份不能作为通过证据。宿主家目录已脱敏成 `/home/<redacted>`。

## 重跑条件（可复现）

- 容器：`idleleo-r4f`，镜像 `idleleo-r3-base:20261204`（`@sha256:70003ed0a18a…`）。
- 二进制：`/opt/candidate/idleleo`，
  SHA-256 `3af6995e9b35abf68adb80a9db198891b677afdf64e59ec135bf7f9ec7317c2a`，
  18,106,932 字节，由 `git archive 516489b63` 在 `golang:1.27.4@sha256:6c84d962…`
  里 `CGO_ENABLED=0 GOARCH=amd64 -mod=vendor -trimpath -buildvcs=false` 构建。
- 运行身份：uid/gid 65534（`nobody`），`setpriv --reuid=65534 --regid=65534 --clear-groups`。
- 命令：

```bash
docker cp cli_i18n_check.sh idleleo-r4f:/tmp/cli_i18n_check.sh
docker exec idleleo-r4f sh -c 'mkdir -p /tmp/cli-i18n && chmod 777 /tmp/cli-i18n &&
  setpriv --reuid=65534 --regid=65534 --clear-groups \
    bash /tmp/cli_i18n_check.sh /opt/candidate/idleleo /tmp/cli-i18n'
docker cp idleleo-r4f:/tmp/cli-i18n/cli-i18n-check.txt .
```

## 为什么必须用非 root

`stats query` 的「拒绝非 root」，只有在非 root 下才走得到：

- 以 `nobody` 跑：`stats query requires root`，`rc=5`（本轮固定的契约）。
- 以 `root` 跑同一命令行：换成
  `stats --path must be a relative path inside --root (unsafe relative path)`、`rc=2`
  ——那是另一个校验分支，与「保持英文的 root 拒绝」无关。

所以复验者用 `docker exec ... bash`（默认 root）跑，会看不到第 20/22 行那个结果，
不是产品回归。

## 结果摘要

- 18 行（`zh/en/fr/fa/ru/ko` × `relay-target`、`listen-port`、`private-key-mutual`）：
  六语各三条参数校验文案均为译文，`rc=2`。
- 4 行固定令牌：`unknown flag: --bogus`（`zh/en`，`rc=2`）、
  `stats query requires root`（`zh/en`，`rc=5`）保持英文原文。
