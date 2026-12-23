# D_DEPLOY 审计环境记录

- 仓库: /home/user/Doubao/chats/38461603898436866/Xray_bash_onekey
- HEAD: 50a277cbb4a10ba5f1359d65e9439b02073cfa6a
- Go: go version go1.27.4 linux/amd64
- nginx: nginx version: nginx/1.18.0 (Ubuntu)
- 二进制: /tmp/idleleo-audit-d
- 二进制 sha256: 3cce1780c9a567ec0b246cfe1ce12a891747f55ce6a7176b7e4b5088552615d7
- 构建参数: GOFLAGS=-mod=vendor GOPROXY=off GOMAXPROCS=1 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags '-s -w'
- 审计时间: 2026-12-23T01:46:48+08:00
- uid=1234 gid=1234

## nginx -V 关键模块
(无 stream/quic/http3 configure 项)
