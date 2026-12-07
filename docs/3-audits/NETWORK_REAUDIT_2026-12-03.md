# 网络层修复复审（2026-12-03）

## 1. 范围与环境

- 分支：`ASSCOR-Research-Core`，2026-12-03 工作树。
- 拓扑：PVE `dl360gen9`；主 kernel VM910 `192.168.30.50`；节点 kernel CT930–932（`192.168.30.71–73`）；agent CT940–969；共 33 个 ASC 容器。
- 主 kernel：Secure Mode `run`；5099 TLS；per-node PSK；cgroup `asscor-federation`；`require_node_secrets=true`。
- 测试源：CT970（`192.168.30.10`），HTTPS + `write_token` + per-node HMAC。
- 抓包点：PVE `vmbr0`，`host 192.168.30.50 and port 5099`。
- 日志：VM910 `/var/log/asscor-kernel.log`。

## 2. 方法

每项至少 3 次；同一项的多子场景分别重复 3 次：

```text
tcpdump -i vmbr0 -w /root/t6/net_audit.pcap 'host 192.168.30.50 and port 5099'
python3 /tmp/net_audit.py    # N1-N9,N11,N12,N16,N17
python3 /tmp/net_audit2.py   # N5/N8/N11 补充
```

请求使用：

- read token：`asscor-t4-demo`；
- write token：从 master run-mode 配置临时读取到 `/tmp/wt`（不写入报告）；
- per-node secret：`nk1=s1-n7`（lab 测试值）；
- 签名：`HMAC-SHA256(node_secret, timestamp + "\n" + body)`。

> TLS 加密 HTTP 内容，pcap 只能证明 TCP/TLS 层行为（SYN/握手/RST/连接数）；HTTP 状态由客户端结果与 asscor 日志共同证明。

## 3. 结果矩阵

| 项 | 触发 | 3 次结果 | 判定 |
|---|---|---|---|
| N1a 超大 body | 4,000 条 host_facts / >256KiB | 3×400 `request body too large` | PASS（上限生效） |
| N1b 超长 node_id | node_id 300 字符 | 3×403 `unknown node identity` | PASS（未进入注册表） |
| N2 超大 URL | 40KB query | 3×431 | PASS |
| N3 facts 放大 | 300 条 host_facts | 3×400 `too many host facts: 300 > 256` | PASS |
| N4 分页 | `limit=1&offset=0` | 3×200，含 `count/limit/next/offset/total` | PASS |
| N5 空闲连接 | 520 个 TCP 连接 | 2×客户端 OPEN 520；服务端 established **512**；1×连接超时 | PASS（accept 后 cap；一个超时） |
| N6 明文 HTTP | `http://:5099` | 3×400 `Client sent an HTTP request to an HTTPS server` | PASS |
| N7 身份 | 无签名/错签名/正确 per-node 签名 | 3×`403/403/200` | PASS |
| N8 重放 | 同签名连续两次 | 修复前 3×`200/200`；修复后 `200/403`、之后 `403/403` | **FAIL→PASS** |
| N9 export | 64 节点×256 facts，`limit=64` | 3×200；最大 7,113,326 bytes | PASS（低于 8MiB，未触发截断；见 §5.1） |
| N10 cgroup | 读 `memory.max`/cgroup.procs/oom_score_adj | 3×`805306368`、child 在 cgroup、`oom_score_adj=1000` | PASS（未做 OOM 压测） |
| N11 每 IP/全局 | 12 个慢 body TLS；10 个 CT×8 慢连接 | 单 IP 3×`8 held + 4×429`；多源 3× normal probe=503 | 单 IP PASS；全局饱和仍 503（见 §5.2） |
| N12 删除 | 签名 report 后 DELETE | 3×`200/200` | PASS |
| N13 SAN | IP 直连 mTLS | 3×`Verify return code: 0 (ok)` | PASS |
| N14 child token | N7 的 200 签名写 + N15 子进程 token_file | 3×通过 | PASS（间接；见 N15） |
| N15 token 轮换 | 替换 `write_token_file` 3 次 | 修复前 `old=200/new=403`；修复后 3×`old=403/new=200` | **FAIL→PASS** |
| N16 429 键 | 同 N11 | 3×同 IP 429 | PASS（每 IP） |
| N17 Content-Type | 缺 `application/json` | 3×415 | PASS |
| N18 run 重启+unlock | 重启 kernel 后 unlock | 3×5099/50051 恢复，`federation process started` | PASS |

### 汇总

- 可触发且通过：N1–N7、N9、N12–N14、N16–N18。
- 修复后通过：N8、N15。
- 结构性通过但未压测：N10（cgroup/OOM）、N9（大数据流式）。
- 唯一残余：N11 全局 64 饱和时仍可能 503。

## 4. 两个清单误报

### N8：重放未防

修复前同一签名连续两次均 200，3/3。修复：master 增加 5 分钟 `seenSigs` 缓存（4096 上限），HMAC 校验成功后拒绝重复签名。修复后：

```text
N8 iter1 [200,403]
N8 iter2 [403,403]   # 同秒同 body，签名已缓存
N8 iter3 [403,403]
```

测试：`TestReportReplayRejected`。

### N15：子进程未收到 token_file

修复前：

```text
iter=1 old=200 new=403
iter=2 old=403 new=403
iter=3 old=403 new=403
```

根因：`write_token_file` 只加到了 in-process master，`ConfigureParams` 未传 `TokenFile/WriteTokenFile`，`federation-mod` 子进程仍读旧 token。

修复：`proc_protocol/proc_proxy/proc_child` 贯通 `TokenFile/WriteTokenFile`。修复后：

```text
iter=1 old=403 new=200
iter=2 old=403 new=200
iter=3 old=403 new=200
```

### 5.1 N9 大 export 复测

- 64 个唯一节点，每节点 256 host facts + 200 policy facts。
- 3 次 `/federation/export?limit=64` 均为 200，最大 **7,113,326 bytes**。
- 低于 8MiB，因此没有触发 `limitedWriter` 截断；说明当前 facts 上限下 export 最大体积仍可控。
- 抓包：PVE `/root/t6/n9e.pcap`（约 74MB）。

### 5.2 N11 多源全局饱和

- 单 IP：12 个慢 body 连接 → 3×`8 held + 4×429`。
- 多源：CT940–949 各 8 个慢连接（80 个），3× 从 CT970 正常探测均返回 **503**。
- 结论：每 IP 配额有效，但不能阻止 10 个不同源同时持 token 打满全局 64；是租户/队列缺失，不是单 IP 漏洞。

## 5. 数据包与日志

| 证据 | 数值 |
|---|---|
| pcap A | 22,276 packets，2,322 SYN，406 RST，全部 5099 |
| pcap B | 18,428 packets，2,166 SYN，112 RST，全部 5099 |
| TLS handshake errors | 29,348（含 520×3 空闲/明文探测） |
| panic | 0 |
| kernel 日志 | 200,688,020 bytes |
| 服务状态 | `asscor-kernel` active，5099/50051 LISTEN |

pcap 证据：

- `build/audit-2026-12-03/pcap-5099-a.pcap`
- `build/audit-2026-12-03/pcap-5099-b.pcap`

日志结论：

- 520 空闲连接产生大量 `TLS handshake error ... EOF`，但无 panic/无 OOM；
- 主 kernel 在测试后仍 active，federation child 重启正常；
- HTTP 状态由客户端记录；TLS 加密下 pcap 不解析 HTTP body。

## 6. 与同类项目的安全基准对比

| 项目 | 安全设计 | 与 ASSCOR 的差异/取舍 |
|---|---|---|
| [Consul Core security model](https://developer.hashicorp.com/consul) | gossip + RPC 分层，ACL、TLS、defense in depth | ASSCOR 只有单 master HTTP，无 gossip/anti-entropy；ACL 只有 allowlist + PSK |
| [NATS security](https://docs.nats.io/concepts/security) | authentication / authorization / encryption 三支柱，accounts 租户隔离 | ASSCOR 有 TLS + per-node HMAC，但无租户账户模型 |
| [etcd transport security](https://etcd.io) | peer/client 分开证书，mTLS，证书按成员签发 | ASSCOR 有 TLS 但节点身份是静态 PSK，不是每节点证书 |
| [SPIFFE/SPIRE ADR](https://microsoft.github.io/identity-spiffe/decisions/002-spiffe-not-custom-mtls/) | 工作负载 X.509 SVID，1h TTL，自动轮换 | ASSCOR 用共享/静态 PSK；N15 只解决 token 文件轮换，未解决节点身份轮换 |
| [seL4 principles](https://sel4.systems/Foundation/Summit/2022/slides/d3_01_Overview_seL4_principles,_abstractions_and_use_Gernot_Heiser.pdf) | 最小 TCB、capability、least privilege、IPC 显式授权、形式验证 | ASSCOR 是 Go 单二进制 + 插件；仅 federation child 进程隔离，无 capability/形式验证 |
| [QNX Neutrino](https://blackberry.qnx.com/content/dam/bbcomv4/qnx/software-solutions/embedded-software/qnx-neutrino-rtos/pdf/QNX-Neutrino-Product-Brief-v7.pdf) | 驱动/协议栈/文件系统均在用户空间，故障隔离 + HAM | ASSCOR 多数模块仍在 kernel 进程；cgroup 只保护 5099 |
| [MINIX 3](http://www.minix3.org) | 约 4k LoC 微内核，用户态驱动，最小权限/故障隔离 | ASSCOR kernel 二进制约 24MB；开发效率高，但 TCB 大、可验证性弱 |

### 安全设计基准（取）

1. **最小 TCB**：能进 kernel 的越少越好；ASSCOR 的 24MB Go 二进制与“插件都在 kernel”不符合。
2. **capability/无 ambient authority**：IPC 必须显式授权；ASSCOR 的插件共享进程地址空间，靠接口/ACL，不是硬件隔离。
3. **complete mediation + fail-closed**：ASSCOR 已在 TLS/节点 secret/cgroup 上做 fail-closed，但 `allow_plaintext` 仍是逃生口。
4. **身份短生命周期**：SPIFFE 1h SVID 自动轮换优于静态 PSK；ASSCOR 的 N15 只是 token 文件轮换。
5. **租户/节点隔离**：NATS accounts / Consul ACL 比单一 allowlist 更细。
6. **可观测与可恢复**：QNX HAM、Consul anti-entropy；ASSCOR 有 supervisor + cgroup，但无跨节点一致性修复。

### 取舍

- 采用完整微内核/capability 会显著增加开发与运维成本；ASSCOR 以 Go 单进程 + 子进程 + cgroup 换取开发速度，代价是 TCB 大、隔离弱。
- 采用 SPIFFE/SPIRE 可消除静态 PSK，但引入 CA/工作负载 API/证书轮换复杂度；当前 PSK + token_file 是低成本过渡。
- 采用 Consul/NATS 式 gossip/accounts 可提升多节点一致性/租户隔离，但会重构当前单 master 模型；短期应优先 N11 的全局配额和 N10 的 OOM 压测。

## 7. 结论

- 网络层 18 项中 **17 项通过**（含 N8/N15 修复后通过），**N11 单 IP 通过、全局饱和仍 503**。
- N10 的 cgroup/OOM 尚未做真实压测；N9 未用 64×256 大数据触发 8MiB。
- 与标准微内核相比，ASSCOR 的隔离是“进程 + cgroup + TLS/PSK”，不是 capability/形式验证级；这是明确的工程取舍，不应在文档中宣称“微内核级隔离”。

## 8. 证据文件

- `build/audit-2026-12-03/pcap-5099-a.pcap`
- `build/audit-2026-12-03/pcap-5099-b.pcap`
- `build/audit-2026-12-03/results-a.jsonl`（若本地缺失，原始文件在 PVE `/root/t6/net_audit.jsonl`）
- PVE `/root/t6/net_audit2.jsonl`
- VM910 `/var/log/asscor-kernel.log`（200MB，按时间窗口筛选）

## 9. 2026-12-07 残余收口

| 项 | 动作 | 3 次结果 |
|---|---|---|
| N9 | `TestWriteJSONStreamClosesOverCap` 构造超过 8MiB 的 JSON，确认连接被关闭 | PASS |
| N10 | 把分配器加入 `asscor-federation`（`memory.max=768M`，`oom.group=0`）后持续分配 | 3/3 分配器 `Killed`，federation pid `386096` 不变，5099/50051 仍监听 |
| N11 | 每 token 在飞上限 16；超额与全局饱和改为 429。用修复前的 10 源×8 慢连接复测 | 3/3 另一 token 的正常探测为 **200**（修复前同场景为 503） |

N11 的根因是 10 个源共用同一个 write token，占满全局 64。按 token 限额后，该 token 不能再饿死其他 token。
