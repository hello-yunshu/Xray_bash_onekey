# `.223` inventory 归档排除项（excluded with reason）

本目录是 `.223` 真实 systemd 门禁 F01–F28 的归档清单目录。`checksums.sha256` 由
`closure-evidence/measured-rework-20261224/regenerate_evidence_checksums.py`
按“仅收录已归档的普通文件”规则最后生成；`EVIDENCE-MANIFEST.json` 记录每个归档
文件的 sha256 与大小。以下条目在原始运行目录中存在，但无法以普通文件形式归档，
已从 checksums 清单移除并在此说明原因（`sha256sum -c checksums.sha256` 不再列出它们）：

| 归档内路径 | 原始形态 / 原因 | 处理 |
|---|---|---|
| `F09/f09-work/reality-root/usr/local/nginx/sbin/nginx` | 符号链接 → `/usr/sbin/nginx`（`.223` 宿主 nginx，记录哈希 `89e04e5220b6ad65d8dbea5ff438ed12ab0117ae9a97d612f10e0d87540f4d24`，本归档未包含该 1.2MB 二进制本体） | excluded：删除符号链接，不列入 checksums |
| `F09/f09-work/tls-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F10/f10-work/reality-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F10/f10-work/tls-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F24/f24-work/container-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F16/geodata-work/success/usr/local/share/xray` | 目录符号链接 → `/etc/idleleo/share/xray`；目标内容已归档在 `F16/geodata-work/success/etc/idleleo/share/xray/`（`geoip.dat`/`geosite.dat`） | excluded：删除符号链接，避免重复归档 |
| `F25/tcp-work/symlink/etc/sysctl.d/90-idleleo-tcp.conf` | 悬空符号链接 → `/tmp/tcp-outside-target`（F25 负向夹具，指向不存在文件） | excluded：删除符号链接 |
| `F14/release-work/root/tmp/release/idleleo` | 归档时已被夹具删除（16,990,368 B 的 idleleo 二进制副本，记录哈希 `2bfb6ad8cce4c6861a1acab2e49b03fc9388d9948cd420fa1429940c5b3aaef0`） | excluded：不在归档内，不列入 checksums |
| `F14/release-work/root/tmp/release/idleleo.previous` | 同上（记录哈希 `2bfb6ad8cce4c6861a1acab2e49b03fc9388d9948cd420fa1429940c5b3aaef0`） | excluded |
| `bin/idleleo` | 16,990,368 B 的 idleleo 二进制副本（记录哈希 `2bfb6ad8cce4c6861a1acab2e49b03fc9388d9948cd420fa1429940c5b3aaef0`） | excluded：二进制未入仓（最终制品在仓库外构建目录，SHA 见 `final-build/`） |

已由符号链接改为真实普通文件副本（哈希与原始 `checksums.sha256` 记录值一致）：

| 归档内路径 | 原符号链接目标 |
|---|---|
| `F19/metadata-work/corrupt-config/usr/bin/idleleo` | `/tmp/evidence-final-223-3047/inventory/F19/metadata-work/corrupt-config/etc/idleleo/install.sh`（sha256 `9a686bada70383c02d77ee1889206503ca7267f583d0bcf0ea55122a14d5b38a`） |
| `F19/metadata-work/from-root/usr/bin/idleleo` | 同目录 `etc/idleleo/install.sh`（`9a686bada…`） |
| `F19/metadata-work/missing-config/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/missing-runtime/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/node/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/unmarked/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/relay/usr/bin/idleleo` | 同目录 `etc/idleleo/install.sh`（sha256 `63fca7b3d8cd58072cf99b6cb44af0b4728266f61b642e6e152757684dc0c964`） |

其他说明：

- `F23/commands.log`、`F23/stdout.txt` 的哈希按归档中的当前内容（采集阶段清理 ANSI
  控制字节后的内容）重新生成。
- 本目录归档对应的运行提交为 `3047db05d73320edc38f1852d74ed1f41563ead3`（不是后续
  候选提交 F）；清单仅保证归档自洽（`sha256sum -c` 0 FAILED），不代表该门禁已在 F 上重跑。