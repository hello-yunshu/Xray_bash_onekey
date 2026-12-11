# Round49：result-error 六语 80×24 与部分 40 列、legacy/relay 首页复核

日期：2026-12-12。候选 `c988c838…`（代码树 `7709a08d3`）。

## result-error 覆盖

在 `idleleo-r49-error-matrix`（由 Reality 节点提交的容器镜像创建的独立副本）重复真实 loopback `18444` 故障注入和回滚。每次均确认配置 SHA-256 恢复为 `49cb9b46…6d64d`、Xray active 并监听 `8443`，随后清理故障规则。

- 80×24：英、中来自 Round43；本轮新增 [fr](evidence/round49-20261212/screenshots80/port-rollback-result-fr-80x24.png)、[fa](evidence/round49-20261212/screenshots80/port-rollback-result-fa-80x24.png)、[ru](evidence/round49-20261212/screenshots80/port-rollback-result-ru-80x24.png)、[ko](evidence/round49-20261212/screenshots80/port-rollback-result-ko-80x24.png)，六语均显示失败原因与已验证恢复。
- 40×24：本轮取得 en、zh、fr 三张真实结果页；fa/ru/ko 因采集器等待连续文本标记不适配换行而未取得有效结果，保持 OPEN。超时/预览文件不作为结果证据。

## 采集停止与恢复

波斯语 40 列等待超过 600 秒；只读检查确认配置已恢复、Xray active、`8443` 正在监听，问题是结果标记被终端换行拆开，而非事务未回滚。停止本地采集进程和对应残留菜单，删除 `18444` 规则；未继续俄/韩 40 列。副本容器与原节点均无残留故障规则。

## home-legacy / home-relay

- [home-legacy](evidence/round47-20261212/screenshots/home-legacy-zh-80x24.png)：空 root 中放置合法 `shell_version=v3.3.6` 的旧版 JSON，经真实 `AuditMigration`/`readLegacyInfo` 进入只读发现页，显示“暂不修改、迁移前检查并备份”和 M/B/D；未执行导入或迁移。
- [home-relay](evidence/round47-20261212/screenshots/home-relay-zh-80x24.png)：合法 `role=relay` 元数据与 relay stream 片段，显示监听/目标、转发未验证和用户管理禁用；未运行 Nginx 或端到端转发。

独立复核对两屏均判 **PASS、无必须修复项**，同时明确证据只覆盖只读发现/角色渲染，不证明真实旧服务、迁移、Nginx 或转发拓扑。

## 边界

18 个 contract ID 均已有真实路由或业务证据，但“都有证据”不等于 18/18 最终签收。剩余 users/add-user/remove-preview/port-preview/result-ok 正在逐屏复核；result-error 的 fa/ru/ko 40 列和六语 120 列、ASCII/RTL、owner 视觉接受、全拓扑与 OPS 继续开放。整体仍 **NO_GO / OPEN**。
