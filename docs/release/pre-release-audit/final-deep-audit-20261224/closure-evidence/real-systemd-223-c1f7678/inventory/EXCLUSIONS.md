# `.223` inventory 归档排除项（excluded with reason）

本目录是 `.223` 真实 systemd 门禁 F01–F28 在候选 F
`c1f76783f817581d439bc4c2b35e58788dcba9c2` 上重跑的归档清单目录。
`checksums.sha256` 由 `regenerate_evidence_checksums.py` 按“仅收录已归档的普通文件”
规则生成；以下条目在原始运行目录中存在，但无法/无需以普通文件形式入仓，已从
checksums 清单移除并在此说明原因（`sha256sum -c checksums.sha256` 不再列出它们）：

| 归档内路径 | 原始形态 / 原因 | 处理 |
|---|---|---|
| `F09/f09-work/reality-root/usr/local/nginx/sbin/nginx` | 符号链接 → `/usr/sbin/nginx`（`.223` 宿主 nginx，sha256 `89e04e5220b6ad65d8dbea5ff438ed12ab0117ae9a97d612f10e0d87540f4d24`，本归档不含该二进制本体） | excluded：删除符号链接 |
| `F09/f09-work/tls-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F10/f10-work/reality-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F10/f10-work/tls-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F24/f24-work/container-root/usr/local/nginx/sbin/nginx` | 同上 | excluded |
| `F16/geodata-work/success/usr/local/share/xray` | 目录符号链接 → `/etc/idleleo/share/xray`；目标内容已归档在 `F16/geodata-work/success/etc/idleleo/share/xray/` | excluded：删除符号链接，避免重复归档 |
| `F25/tcp-work/symlink/etc/sysctl.d/90-idleleo-tcp.conf` | 悬空符号链接 → `/tmp/tcp-outside-target`（F25 负向夹具） | excluded：删除符号链接 |
| `F14/release-work/root/tmp/release/idleleo` | 16,990,368 B 的 idleleo 二进制副本（sha256 `0e6b3755f6d3db155d7e7184af1e407847f10bde34dcbfe1a8dff5a5c722a96c`） | excluded：二进制不入仓，哈希见 `final-build/SHA256SUMS` |
| `F14/release-work/root/tmp/release/idleleo.previous` | 同上 | excluded |
| `bin/idleleo` | 16,990,368 B 的 idleleo 二进制副本（sha256 同上） | excluded：二进制不入仓 |

已由符号链接改为真实普通文件副本（哈希与原始 `checksums.sha256` 记录值一致）：

| 归档内路径 | 原符号链接目标 |
|---|---|
| `F19/metadata-work/corrupt-config/usr/bin/idleleo` | 同目录 `etc/idleleo/install.sh`（sha256 `9a686bada70383c02d77ee1889206503ca7267f583d0bcf0ea55122a14d5b38a`） |
| `F19/metadata-work/from-root/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/missing-config/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/missing-runtime/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/node/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/unmarked/usr/bin/idleleo` | 同上（`9a686bada…`） |
| `F19/metadata-work/relay/usr/bin/idleleo` | 同目录 `etc/idleleo/install.sh`（sha256 `63fca7b3d8cd58072cf99b6cb44af0b4728266f61b642e6e152757684dc0c964`） |
