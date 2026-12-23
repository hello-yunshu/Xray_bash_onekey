# ACME 链路审查备注（Agent D）

## 已静态审查并通过的校验
- validateConfig：HTTP-01 需要 domain/webroot/cert/key；DNS-01 需要 domain/cert/key；challenge 仅限 http-01/dns-01。
- validateEAB：EAB kid/HMAC 必须成对；禁止空白字符；HMAC 按 base64url（RawURL/URL）解码，空值拒绝。
- newDNSProvider（exec）：hook 必须绝对路径、常规文件、可执行、不可被组/他人写、属主为 root 或当前管理器用户。
- newDNSProvider（rfc2136）：nameserver 必填（缺省补 53）；TSIG key/secret 成对；secret 必须 base64；算法经 normalizeTSIGAlgorithm 白名单。
- 传播超时/轮询间隔：超时可为 0（默认 60s），轮询必须 >0；非法时长拒绝。
- 账号密钥：加载既有 PEM（SEC1 EC / PKCS#1 RSA / PKCS#8），拒绝加密 PEM 与非签名密钥类型；缺失才生成 P256。
- 证书替换：证书/密钥先临时写并 fsync，先 rename 证书再 rename 密钥；密钥失败则回滚旧证书。

## 本环境未验证（离线沙箱 + 非 root）
- 真实 ACME 目录签发、HTTP-01 webroot 质询可达性、DNS-01 exec/RFC2136 TSIG 记录传播与核对。
- EAB 向 CA 注册、自动续期窗口判定、续期失败清理、撤销流程。
- 原因：`xray cert issue/renew` 要求 root root（非 `/` 根直接 usage 拒绝），且离线环境不可达公网 ACME；internal/acme 包测试在本地通过（cached）。
