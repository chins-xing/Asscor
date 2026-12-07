# 网络层红队问题清单（2026-11-30）

来源：`ASSCOR_REDTEAM_2026-11-30.md` 的 12 轮演练。仅列网络层；节点/主 kernel root 的本地改分配置另见演练记录。

| ID | 问题 | 严重度 | 状态 | 修复/证据 |
|---|---|---|---|---|
| N1 | `/federation/report` 无 node_id/节点数上限，900MB 注册表 OOM | P0 | **已修复** | node_id ≤128、节点 ≤64、body ≤256KiB；`TestValidateNodeReportBounds`、`TestCollectorNodeCap` |
| N2 | `/federation/check` 940KB URL + 不读 1.8MB 响应 OOM | P0 | **已修复** | `MaxHeaderBytes=32KiB`、src/dst ≤512、在飞 64；`TestMasterCheckRejectsOversizedParams` |
| N3 | `host_facts/policy_facts` 放大到 65/77MB 响应 | P0 | **已修复** | 每节点各 ≤256、节点 ≤64、字段/zone 上限、8MB 流式硬上限；`TestValidateFactCaps`、`TestValidateFieldCaps` |
| N4 | 全量序列化 `/nodes`、`/export` 无分页 | P1 | **已修复** | `limit/offset`（默认 32，最大 64）、`total/next`、8MB 上限；`TestNodesPaginationAndAllowlist` |
| N5 | 空闲连接/慢连接无硬上限 | P1 | **已修复** | `MaxConnections=512`、`ReadHeaderTimeout=5s`、在飞 64；15k 空闲测试原本无影响 |
| N6 | demo token 明文 HTTP 传输 | P0 | **已修复** | 非 loopback master 无 TLS 拒绝启动；`require_tls`/`tls_cert/tls_key`，reporter HTTPS/CA；lab 仅 TLS 监听，HTTP 400 |
| N7 | 任意 `node_id` 可抢注/覆盖，无身份绑定 | P0 | **已修复（强制 per-node）** | `node_secrets`/`node_secret` + `require_node_secrets`；lab 已配置 nk1–nk3，共享 token 无签名写入 403；`TestPerNodeSecretIdentity`、`TestRequireNodeSecrets` |
| N8 | report 无签名/防重放 | P1 | **已修复** | 时间戳 + HMAC；新增 5 分钟签名重放缓存（4096 上限）；同签名第二次 403；`TestReportReplayRejected` |
| N9 | `/federation/export` 全量、无响应上限 | P1 | **已修复** | 分页 + 流式 8MiB 硬上限；`TestWriteJSONStreamClosesOverCap` 实测截断。ASC 拓扑 64×256 facts 最大 7,113,326 bytes，低于上限 |
| N10 | 5099 与 50051/50052 同进程，OOM 一起停 | P1 | **已修复并压测** | cgroup `memory.max=768M`、`oom.group=0`。向该 cgroup 注入分配器 3/3 被 Killed，federation pid 与 5099/50051 保持 |
| N11 | 持 token 慢 body 可让 federation API 503；429 可匿名触发 | P2 | **已修复** | 每 IP 8 + 每 token 16 + 全局 64；超额与全局饱和均为 429。10 源×8 慢连接后，另一 token 探测 3/3 仍 200；`TestPerTokenInFlightDoesNotStarveOtherToken` |
| N12 | 节点视图无删除/TTL/重置 | P2 | **已修复** | `[federation] report_ttl_sec` + `DELETE /federation/nodes?node_id=`；`TestCollectorTTLAndDelete` |
| N13 | 服务端证书 SAN 不含 192.168.30.50 | P3 | **已修复** | server.crt 重签加入 `IP:192.168.30.50`；3/3 `openssl s_client -verify_ip 192.168.30.50` = 0 |
| N14 | 进程隔离 child 未收到 write_token | P0（已修） | **已修复** | `proc_protocol/proc_proxy/proc_child` 传递；R11 验证 403 |
| N15 | 静态 write_token 不轮换 | P1 | **已修复** | `token_file`/`write_token_file` 每请求热读取，并贯通 `federation-mod` 子进程；lab 3/3 新 token 200/旧 403 |
| N16 | 429 限流键未确认全局/每 IP | P2 | **已确认（每 IP）** | `RateLimiter` 以 `clientAddr` 为键；单 IP burst 只影响本 IP |
| N18 | Secure Mode run 重启后 federation 插件在 unlock 前按空配置初始化，5099 不监听；unlock 不回灌插件 | P1 | **已修复并集成验证** | `Plugin.Reload`/`Proxy.Reload` + `k.GetPlugin("federation")`；run 模式重启+unlock 后 5099 自动监听，旧 token 写 403 |
| N17 | `Content-Type` 未校验、未知字段静默忽略 | P3 | **已修复（Content-Type）** | 配置 write_token 时要求 `application/json`；未知字段仍忽略 |

## 修复原则

1. 先做资源上限（N1–N5、N9），避免单请求/少量请求打停 kernel；
2. 再做身份与传输（N6–N8、N15），这是下一批；
3. 最后做隔离与运维（N10、N12、N16）。

## 当前残余（2026-12-07 收口）

- 网络层 N1–N18 均已关闭。
- N9：8MiB 截断由单测触发；ASC 拓扑可达上限 7.11MB，低于硬帽。
- N10：cgroup 内分配器 3/3 被杀死，kernel 端口与 federation 子进程存活。
- N11：同一 token 最多 16 个在飞；此前能打出 503 的多源攻击，修复后正常探测 3/3 为 200。
