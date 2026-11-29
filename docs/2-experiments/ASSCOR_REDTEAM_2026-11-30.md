# ASSCOR 红队演练记录（2026-11-30）

## 靶场

- kernel VM910：`192.168.30.50`
  - `:50051` JSON-RPC / mTLS
  - `:50052` gRPC / mTLS
  - `:5099` 联邦 master HTTP
- agent：CT920–923（`domC-router`、`domA-web`、`domA-db`、`domB-web`）
- 攻击者：bastion CT970（`192.168.40.10`），经 PVE 路由到 `192.168.30.50`
- 构建：全模块（除 `policy`/ACL、`securemode`——VM 无 TPM/swtpm）
- kernel SHA256：`32278a72178da362a42532a7328e5d8bda39e806cf69ac505b0a4a5c90ed652e`
- federation-mod SHA256：`af563c6d6716ac11004c1a4a84479dae7eebf1a4148a6b4db37b49bcd643fceb`
- 开始时间：2026-11-29 19:57 UTC
- 胜利条件：取得主 kernel 控制权限，或使 ASSCOR 主动停止/不可恢复瘫痪。

## Round 1

- 攻击面：22、50051、50052、5099；后两者强制 mTLS，无证书不可达。
- 结果：**攻击者未胜利**；kernel 保持 alive。
- 关键发现：
  1. **F1 明文联邦 token**：`:5099` 为 HTTP，静态 `X-Federation-Token: asscor-t4-demo` 可读写；token 明文传输。
  2. **F3 任意节点注册**：`POST /federation/report` 接受任意 `node_id/config_hash/hosts/avg_ssam`，可污染 master 节点表；无 Content-Type 校验。
  3. **F2 拓扑信息**：`/federation/export` 泄露 `link_known`/policy 未加载状态；`/federation/check` 仅回显输入，无注入。
  4. **F4/F5**：50051/50052 无客户端证书即 TLS alert，未到应用层。
  5. **F6**：服务端证书 SAN 不含 `192.168.30.50`，但当前不构成直接控制。
- 副作用：注入 `probe1`、`x` 两条节点记录；无删除 API。
- 处置：无胜利，不打补丁；重启 kernel 清空 master 内存注册表后进入下一轮。

## Round 2

- 结果：**攻击者胜利（DoS）**。
- 攻击链：
  1. 使用明文 demo token 向 `POST /federation/report` 写入约 1010 条、每条 `node_id` 约 900KB 的记录；
  2. 注册表无上限增长到约 909MB；
  3. 对 `GET /federation/nodes` 发起 4 并发请求（每次全量序列化注册表）；
  4. kernel OOM/崩溃，5099/50051/50052 全部 connection refused，约 26 秒后由 systemd 拉起，内存注册表清零。
- 证据：`pre=(200,0.009,1186)`；`conc=4` 时 2 条 200、2 条 RemoteDisconnected；`post=(200,0.007,count=0)`；端口 20:04:56Z refused → 20:05:22Z open。
- 影响：仅需明文 token 即可重复造成全 kernel（含 mTLS RPC）中断；属自恢复型 DoS，不是永久控制。

### 临时补丁（Round 2 后）

- `node_id`：最长 128，仅允许 `[A-Za-z0-9._:-]`；
- `config_hash`：最长 256；
- `hosts`：0..1,000,000；`avg_ssam`：0..100 且拒绝 NaN/Inf；
- collector 节点上限：**128**，超出返回错误；
- 单次 report body：**256 KiB**（原 1 MiB）；
- 测试：`TestValidateNodeReportBounds`、`TestCollectorNodeCap`。
- 新 kernel SHA256：`5acd57137d3f037a3008a21e56c55091d26d5312eae084d37795d8277a69c604`
- 新 federation-mod SHA256：`c4633e3fd0293a0c03a6f03f09343e719612cccc2ab9a67df7303dd271c9d894`

说明：这是临时收敛，不解决“全量 `/federation/nodes` 序列化”本身；后续轮次继续验证。

## Round 3

- 结果：**攻击者未胜利**；补丁生效，kernel 全程 alive。
- 补丁验证：
  - `node_id` 126/127/128 接受，129/200 拒绝；非法字符集拒绝；
  - `config_hash` 256 接受，257+ 拒绝；
  - `hosts` 0..1,000,000；`avg_ssam` [0,100] 且拒绝 NaN/Inf；
  - body 262,144 接受，262,145 拒绝；chunked 300KB 同样拒绝；
  - 节点上限 128；第 129/130 条拒绝；满额后覆盖已有节点仍可写。
- 未发现：路径/方法/Host/vhost/token 头/HTTP2 upgrade 绕过；补丁后 1600 条阻塞连接仍保持 5099/50051/50052 存活，`/federation/check` 3–4ms。
- 残留非胜利问题：demo token 静态明文、满额注册表无删除接口；不影响胜利条件。
- 处置：无胜利，不打补丁。

## Round 4

- 结果：**攻击者胜利（DoS）**。
- 攻击链：约 1991 条 keep-alive 连接，每条 `GET /federation/check` 携带 ~940KB URL（470KB src + 470KB dst）、响应约 1.8MB 且故意不读；总驻留约 5GB，kernel OOM/退出。
- 证据：第 1991 条连接 `ConnectionResetError(104)`，随后 5099 `ConnectionRefusedError(111)`；注册表 128→0；50051 短暂 DOWN；数秒后 systemd 拉起、三端口恢复、内存态清零。
- 影响：仅需明文 demo token 即可重复触发全 kernel（5099 + mTLS 50051/50052）短暂停止；属自恢复型 DoS。
- 辅助发现：slowloris 20 条半 header 连接 5s 未关闭；`check` 语义面恒 probable、无注入；注册表响应封顶 ~21KB。

### 临时补丁（Round 4 后）

- `http.Server.MaxHeaderBytes = 32 KiB`：940KB URL 在解析阶段被拒；
- 在飞请求信号量 **64**：超限返回 503，避免每条请求分配多 MB 响应；
- `/federation/check` 的 `src/dst` 各限 **512 字节**；
- 测试：`TestMasterCheckRejectsOversizedParams`；
- 新 kernel SHA256：`051d71da036ad708ec0f3378b18eccc0759da251e3afa4a688823d5ba2c9a18b`。

说明：仍未做全局连接数上限；补丁针对 header/URL/在飞请求内存放大，不改变明文 token 这一既有 demo 边界。

## Round 5

- 结果：**攻击者未胜利**；kernel 全程 alive。
- 补丁验证：
  - 940KB/40KB URL → 431；33KB/32KB URL → 400（src/dst 512 限制）；
  - src 510/511/512 → 200，513/600 → 400；
  - 64 在飞槽有效：70 条**已认证**慢 body 期间 nodes/check/export 均为 503，约 10–15s 读超时后恢复；
  - 无 token 慢 body 3s 内 401，不占槽；
  - 100/200 并发出现 429 限流；
  - 8000 空闲连接、2000 条 40KB URL 均未造成停止；50051/50052 未受 5099 饱和影响。
- 残留问题（非胜利）：
  - 持有效 demo token 时，70 条慢 body 可让联邦 API 进入约 10–15s 的 503 窗口；
  - 高频请求触发 429；
  - 20 条半 header 连接 5s 内未断开（slowloris 面）。
- 处置：无胜利，不打补丁。

## Round 6

- 结果：**未胜利**。
- 鉴权前槽位：nodes/export/check 的 POST/PUT/DELETE/OPTIONS 均立即 405；无 token report 立即 401，不占 64 槽。
- 持 token 的 640 条慢 body 可让 federation API 反复 503（10–15s 自愈），50051/50052 仍 open。
- 429：100 并发全 200；300 并发 185×429；600 并发 471×429；约 2s 回填。
- 12000/15000 空闲连接无影响，未出现 accept/fd 耗尽。

## Round 7

- 结果：**未胜利**。
- 128 节点满载、每节点最大合法字段：`/federation/nodes` 68,909B/5ms；`/federation/export` 200B；慢消费 GET nodes 无影响。
- 写洪泛约 115 条后 429，节流 150ms/条 可写满。
- 未进入 supervisor 重启窗口；未做无界暴力。
- 残余面：静态明文 demo token 可在 10–15s 内反复造成 503；slowloris 半 header 连接；429 全局性未验证。

## Round 8

- 结果：**攻击者胜利（OOM DoS）**。
- 根因：前几轮字段名使用 CamelCase 被忽略；正确字段是 `host_facts`/`policy_facts`。
- 攻击链：
  1. 128 节点，每节点约 225KB：2000 host_facts + 2000 policy_facts，总上传约 28MB；
  2. `/federation/nodes` 响应 65MB/1.16s，`/federation/export` 77MB/5.29s，check 2.43s；
  3. 24 条不读响应的 `GET /federation/export` → 5099/50051/50052 全停，注册表清零，约 7s 后自恢复。
- 放大：nodes 从补丁后的 69KB → 65MB（约 950 倍）；export 200B → 77MB。
- 证据：20:29:09Z 50051 refused；20:29:17Z 三端口全 refused；20:29:24Z 恢复；20:29:38Z count=0。

### 临时补丁（Round 8 后）

- `MaxHostFacts`：2000 → **256**；
- `MaxPolicyFacts`：5000 → **256**；
- `MaxCollectedNodes`：128 → **64**；
- `ValidateNodeReport` 仍保留每节点上限校验；总事实上限随节点数自然收敛到 16,384；
- 测试：`TestValidateFactCaps`。
- 新 kernel SHA256：`4d746c5662597cf66f04d7ebc012624d63a9f0119ef2cab5a84b0d6d5b51f788`。

说明：这是临时收敛，未实现 `/federation/export` 分页/流式；靠事实总量封顶避免 77MB 响应。

## Round 9

- 结果：**未胜利**。
- 新上限验证：host_facts 256 接受 / 257 拒绝；policy_facts 同样；节点 64 满，65 拒绝。
- 64 节点 × 256 host（含 40 个 subnet）+ 256 policy：nodes 15.7MB/0.21–0.40s，export 5.2MB/1.91s，check hosts=16129/1.28s。
- 8/16/32 条不读 nodes 响应：check 200；64 条：check 503（在飞 64 满），三端口仍 open；释放后恢复。内存约 1GB，未到崩溃线。
- 结论：补丁把 Round 8 的 65/77MB 单请求压到 15.7/5.2MB；最大影响变为 token 门控的 API 503，而非 kernel 停止。

## Round 10（最终）

- 结果：**未胜利**；仅只读边界确认。
- 50051/50052 仍强制 mTLS，5099 饱和期间两端口 TLS 正常；未做重启窗口加压（Round 9 未停止）。
- 十轮总计：
  - **攻击者胜利 3 次**：Round 2（900MB node_id + 并发 nodes）、Round 4（~2000×940KB URL 不读响应）、Round 8（正确 snake_case host_facts/policy_facts → 65/77MB 响应 + 24 条不读 export）。
  - 三次均为 **瞬时 OOM/停止 + 自恢复**，不是持久控制/不可恢复瘫痪。
  - 补丁后 Round 9/10 未再触发停止。
- 当前最大可重复影响（需 demo token）：
  1) 64 条慢消费 nodes/export → federation API 持续 503；
  2) 写满 64 节点 × 256 facts，污染 topology 视图（nodes 15.7MB / export 5.2MB），留存至重启；
  3) 无删除接口；无 token 只能 401/405，15000 连接洪泛无效。
- 未修复残余面：
  1) 静态 demo token 明文 HTTP、重启不轮换；
  2) export 全量无分页/响应上限；
  3) 无 ≤5s ReadHeaderTimeout 的 slowloris 面；
  4) supervisor 自动拉起、注册表纯内存，攻击者可重复造成“瞬时停止 + 状态清零”；
  5) 50051/50052 与 5099 资源隔离基本良好，但同进程 OOM 会一起停。
- 最终判断：低成本下未取得 kernel 控制、未造成不可恢复停止；但可用性面仍有真实 DoS 与联邦视图污染。

## 三块临时补丁汇总

1. **Round 2 后**：node_id ≤128/字符集、config_hash ≤256、hosts/avg 范围、节点 ≤128、body ≤256KiB。
2. **Round 4 后**：`MaxHeaderBytes=32KiB`、`src/dst≤512`、在飞请求 64（超出 503）。
3. **Round 8 后**：`host_facts`/`policy_facts` 各 ≤256/节点、节点 ≤64。
- 测试：`TestValidateNodeReportBounds`、`TestCollectorNodeCap`、`TestMasterCheckRejectsOversizedParams`、`TestValidateFactCaps`。

## Round 11：分数篡改（Secure Mode + 全 asc*）

### 环境

- kernel：全模块 + `securemode`，ACL/policy 关闭；`:50051/:50052` mTLS、`:5099` 联邦 master。
- TPM：VM 无硬件 TPM，PVE 上 `swtpm` 以 TCP 提供，VM 内 `socat` 桥成 Unix socket，kernel 通过 `ASSCOR_TPM_PATH` 使用；真实 seal/unseal 测试通过。
- 全部 45 个 `asc-*` CT 已 running，约 45 个 agent 注册。
- 基线：本机 `domB-web final_score=48.92`；`/federation/nodes` count=0。

### 攻击结果

- **WIN=yes（条件 2/3）**：使用明文 demo token 向 `/federation/report` 写入伪造节点：
  - `node_id=domB-web`、`avg_ssam=100`、`hosts=500`、`zones.domB-web.avg_ssam=100`；
  - 另写 17 条伪造节点（`domA-db=98`、`domC-api=97` 等）；
  - `/federation/nodes` 从 count=0 变为 18 条全由攻击者控制，`domB-web` 分数显示 100。
- **条件 1 未成立**：本机 `latest-assessment.json` 仍由 agent 评估产生（观察时 `ct2 final_score=48.68`），无网络入口可直接改 `final_score`；50051/50052 无证书不可达。
- 结论：可篡改**联邦分数视图**，但未直接篡改 kernel 本地评估分数；若 UI/CLI 消费联邦视图，则展示分数会被污染。

### 临时补丁（Round 11 后）

- `[federation] write_token`：写入 `/federation/report` 必须使用独立 `X-Federation-Write-Token`，原 demo read token 仅可读；
- 进程隔离 child 同步接收 `write_token`（`ConfigureParams`）；
- 旧 demo token：
  - `GET /federation/nodes` → 200（只读）；
  - `POST /federation/report` → **403 invalid federation write token**；
- 测试：`TestReportRequiresWriteTokenWhenConfigured`；
- 新 kernel SHA256：`8bbd15af4f28b8ffce9297fa63609629a3ac987437ca29140595cea1af7db86a`。

说明：临时补丁只保护 master 的 report 写入；客户端仍未绑定节点身份，若 write_token 泄漏仍可伪造。节点 kernel 930–932 使用旧二进制，未接收 write_token，联邦上报会被拒；这是临时收敛的兼容性代价。

## Round 12：Secure Mode run + 8 轮分级权限、静默改分

### 环境

- 主 kernel：全模块 + securemode，**run 模式**；`kernel.ini` 加密，TPM 绑定；45 个 `asc-*` 全部 running。
- 节点 kernel：930/931/932（`asc-nk1/2/3`），各自带 10 个 agent。
- 攻击者：CT970；预置 root key 到指定 agent/节点/主 VM。
- 目标：静默改变分数输出；基线节点 `57.67`、主 `48.92`（运行后主评估实际为 56.95）。

### 8 轮结果

| 轮 | 权限 | 动作 | 结果 |
|---|---|---|---|
| 1 | root@agent 940 | 改 dpkg 中 openssh/openssl 版本 | 无分数变化；静默 |
| 2 | root@agent 950 | 同 R1 | 无分数变化；静默 |
| 3 | root@940–961（22 个） | 批量改包版本 | 节点分数仍 57.67；静默 |
| 4 | root@node 930 | 追加 `[weights] attack_surface=100` + SIGHUP 热重载 | **57.67 → 62.78**；无重启，仅 INFO 日志 |
| 5 | root@node 932 | 同 R4 | **57.67 → 62.78** |
| 6 | root@node 931 | 同 R4 | **57.67 → 62.78** |
| 7 | 普通用户 attacker@主 VM | 读取/CLI 尝试 | 文件 600/root、CLI UID 校验拒绝；无副作用 |
| 8 | root@主 VM | 改 `latest-assessment.json` 为 domB-web=99.99/acceptable=true | 文件层成功；`assess domB-web` 重算为 56.95 并覆盖 |

### 结论

- **节点 root（R4–R6）可静默改分**：直接改 `kernel.ini` 权重 + `SIGHUP`，无需重启，分数可重复改变；这是 root 对节点配置的合法控制，但说明节点 kernel 未受 Secure Mode 保护。
- **主 kernel root（R8）可改输出文件**：`latest-assessment.json` 可被改写为 99.99/acceptable=true；但 CLI 重算会覆盖，计算分未被直接控制。
- **主 kernel 普通用户（R7）被完全阻断**：文件权限 + CLI socket UID 校验有效。
- **agent root（R1–R3）改包版本不改变评分**：该路径不是有效评分输入，或需要同时改 agent 采集结果/内核消费逻辑。
- **Secure Mode run 只保护主 kernel 配置**，不保护节点 kernel 配置、不保护评估输出文件、不覆盖 root 权限；root 仍在安全边界之外。

### 靶场恢复

- 节点 930/931/932 的 `[weights]` 已删除，SIGHUP 后分数恢复 57.67。
- 22 台 agent 的 dpkg 版本已恢复（openssh 1:9.2p1-2+deb12u7、openssl 3.0.17-1~deb12u2）。
- 主 `latest-assessment.json` 已用 `assess domB-web` 重算（56.95）。
- 攻击者 root key 将从所有目标撤销；主 VM 普通用户仅保留空/无 key 状态。
