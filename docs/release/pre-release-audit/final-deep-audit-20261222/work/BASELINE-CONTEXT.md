# 本轮共享审计上下文（只读）

- 仓库：`/home/user/Doubao/chats/38461603898436866/Xray_bash_onekey`
- 当前分支：`audit/final-deep-audit-20261223`，HEAD/`origin/main` = `50a277cbb4a10ba5f1359d65e9439b02073cfa6a`（2026-12-22 18:54 +0800，PR #251 合并后，工作树应保持干净）
- Baseline A：Bash 正式 Release `v3.3.7` = `380175139a0cae4bcad6f4ce4e0bd3b9006a87fc`（必须保持默认安装入口）
- Baseline B：`origin/main` 最新 + 未合并分支（若远端仍只有 audit/docs 分支则注明无新功能 PR）；关注 RillML/Rill Agent 是否在 main 有新增
- Baseline C：当前 Go 候选 `main 50a277cbb`（最新预发布 tag `go-v0.3.0-rc.2` = `cf6d5b6e62cf9cc3fb3e10350a252c00fd257b35`，rc.2 后 main 又合入 41 文件修复）
- 交付新目录：`docs/release/pre-release-audit/final-deep-audit-20261222/`；只可在分配给自己的 `work/<角色>/` 与 `evidence/` 指定子目录写入；不得改产品代码、不得改既有 `docs/release/pre-release-audit/01–19`、`evidence/`、`recompute_stats.py`。
- 禁止：发布/打 tag/改 main/合并 PR/推送/使用生产私钥/覆盖 API 稳定 bridge 清单；不得把历史 28/28、P0 17/17、L0 83/83、全绿 CI 当作本轮通过依据。
- 用户已裁决：N11/R11 维持“不做”，仅核对批准记录与实现一致，记为已批准 `INTENTIONAL_DIFFERENCE`，不得重开为缺陷。
- 环境：Linux x86_64、2 vCPU、约 4GB、uid 1234 非 root；`unshare -rmun` 可用；Go 1.27.4、Python 3.12、nginx 1.18.0 存在；xray/qrencode/docker 缺失、systemd 不可用。Go 使用 vendor，建议 `GOFLAGS="-mod=vendor" GOPROXY=off`，如需跑重测试设 `GOMAXPROCS=1` 避免争用。
- 既有历史审计文档在 `docs/release/pre-release-audit/` 可作线索，不得直接抄结论；每条结论必须有实际源码/命令/输出支撑。交付模板要求的 01–14 文件由主代理统一合成，子代理输出结构化原始发现即可。