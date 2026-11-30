# 网络层红队问题清单（2026-11-30）

来源：`ASSCOR_REDTEAM_2026-11-30.md` 的 12 轮演练。仅列网络层；节点/主 kernel root 的本地改分配置另见演练记录。

| ID | 问题 | 严重度 | 状态 | 修复/证据 |
|---|---|---|---|---|
| N1 | `/federation/report` 无 node_id/节点数上限，900MB 注册表 OOM | P0 | **临时修复** | node_id ≤128、节点 ≤64、body ≤256KiB；`TestValidateNodeReportBounds`、`TestCollectorNodeCap` |
| N2 | `/federation/check` 940KB URL + 不读 1.8MB 响应 OOM | P0 | **已修复** | `MaxHeaderBytes=32KiB`、src/dst ≤512、在飞 64；`TestMasterCheckRejectsOversizedParams` |
| N3 | `host_facts/policy_facts` 放大到 65/77MB 响应 | P0 | **部分修复** | 每节点各 ≤256、节点 ≤64、字段/zone 上限、8MB 响应上限；`TestValidateFactCaps`、`TestValidateFieldCaps` |
| N4 | 全量序列化 `/nodes`、`/export` 无分页 | P1 | **部分修复** | `limit/offset`（默认 32，最大 64）、`total/next`、8MB 上限；`TestNodesPaginationAndAllowlist` |
| N5 | 空闲连接/慢连接无硬上限 | P1 | **部分修复** | `MaxConnections=512`、`ReadHeaderTimeout=5s`、在飞 64；15k 空闲测试原本无影响 |
| N6 | demo token 明文 HTTP 传输 | P0 | **已修复** | 非 loopback master 无 TLS 拒绝启动；`require_tls`/`tls_cert/tls_key`，reporter HTTPS/CA；lab 仅 TLS 监听，HTTP 400 |
| N7 | 任意 `node_id` 可抢注/覆盖，无身份绑定 | P0 | **已修复（强制 per-node）** | `node_secrets`/`node_secret` + `require_node_secrets`；lab 已配置 nk1–nk3，共享 token 无签名写入 403；`TestPerNodeSecretIdentity`、`TestRequireNodeSecrets` |
| N8 | report 无签名/防重放 | P1 | **已修复** | `X-Federation-Timestamp` + HMAC-SHA256(write_token, ts+body)，5 分钟窗口；`TestReportRequiresWriteTokenWhenConfigured` |
| N9 | `/federation/export` 全量、无响应上限 | P1 | **已修复** | 分页 + `json.Encoder` 直接流式写出；不再先 Marshal 整个响应 |
| N10 | 5099 与 50051/50052 同进程，OOM 一起停 | P1 | **已修复（Linux fail-closed）** | child `GOMEMLIMIT=512MiB`、`oom_score_adj=1000`、cgroup v2 `memory.max=768M`/`pids.max=64`；cgroup 不可用时 child 不启动，kernel 保留 50051/50052 |
| N11 | 持 token 慢 body 可让 federation API 503；429 可匿名触发 | P2 | **已修复（每 IP）** | 全局 64 + 每 IP 8；单 IP 不能占满全局，超出为 429；全局饱和仍可能 503 |
| N12 | 节点视图无删除/TTL/重置 | P2 | **已修复** | `[federation] report_ttl_sec` + `DELETE /federation/nodes?node_id=`；`TestCollectorTTLAndDelete` |
| N13 | 服务端证书 SAN 不含 192.168.30.50 | P3 | **未修复（低）** | mTLS 客户端证书仍有效 |
| N14 | 进程隔离 child 未收到 write_token | P0（已修） | **已修复** | `proc_protocol/proc_proxy/proc_child` 传递；R11 验证 403 |
| N15 | 静态 write_token 不轮换 | P1 | **已修复** | `token_file`/`write_token_file` 每请求热读取；`TestTokenFileHotRotation` |
| N16 | 429 限流键未确认全局/每 IP | P2 | **已确认（每 IP）** | `RateLimiter` 以 `clientAddr` 为键；单 IP burst 只影响本 IP |
| N18 | Secure Mode run 重启后 federation 插件在 unlock 前按空配置初始化，5099 不监听；unlock 不回灌插件 | P1 | **已修复并集成验证** | `Plugin.Reload`/`Proxy.Reload` + `k.GetPlugin("federation")`；run 模式重启+unlock 后 5099 自动监听，旧 token 写 403 |
| N17 | `Content-Type` 未校验、未知字段静默忽略 | P3 | **已修复（Content-Type）** | 配置 write_token 时要求 `application/json`；未知字段仍忽略 |

## 修复原则

1. 先做资源上限（N1–N5、N9），避免单请求/少量请求打停 kernel；
2. 再做身份与传输（N6–N8、N15），这是下一批；
3. 最后做隔离与运维（N10、N12、N16）。

## 当前残余（2026-12-01 复核）

- **N13（P3，唯一未修复项）**：gRPC 服务端证书 SAN 为 `DNS:ASCOR Kernel Server, DNS:localhost, DNS:asc-kernel-vm, IP:127.0.0.1`，不含 `192.168.30.50`；以 IP 直连 mTLS 时主机名校验会失败。修复：用同一 CA 重签 server.crt，加入 `IP:192.168.30.50`。
- **N1（临时修复）**：节点/body/facts 上限已加，但仍是内存注册表 + 无持久化审计；按“临时”保留，N12 的 TTL/删除只解决留存。
- **N3/N4/N5（部分修复）**：已加 facts/响应/分页/连接上限；但大响应仍可能接近 8MiB，15k 空闲连接的长期回归未重跑。
- **N9（已流式）**：export 不再整包 Marshal，但流式写出后没有硬响应字节上限，依赖分页 + facts 上限。
- **N10（Linux fail-closed）**：cgroup 不可用时 child 不启动；未做真实 OOM 压测，非 Linux 平台无隔离。
- **N11（每 IP）**：单 IP 最多 8 个在飞，超出 429；全局 64 饱和时其他客户端仍可能 503。
