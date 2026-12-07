# 信息完整性与防篡改审计（2026-12-07）

只记录，不改代码。证据取自当前 `ASSCOR-Research-Core` 工作树，行号对应该次阅读。

## 范围

评估结果、落盘文件、命令通道、联邦上报、TPM/二进制绑定、算法常量、扩展包校验。不把“root 改自己的配置”算成网络攻击，但要标明它是否被完整性机制挡住。

## 结论

传输和命令通道有 HMAC/TLS，能发现**在途篡改**。落盘的分数文件、算法常量被改后的处置、agent 二进制上报，都还没有形成“写入可验、读出必验、验失败即停”的闭环。root 改 `latest-assessment.json` 仍然能改变展示，直到下一次重算。

## 已成立的保护

| 对象 | 机制 | 证据 |
|---|---|---|
| 远程命令 | HMAC-SHA256、5 分钟时间窗、未来时间拒绝、command id 重放缓存；无密钥则拒绝 | `internal/agent/agent.go` `verifyCommandSignature` |
| 联邦 report | 时间戳 + HMAC；配置了 `node_secrets` 后必须用该节点密钥；签名 5 分钟重放缓存 | `extensions/federation/master.go` `verifySignature` |
| 联邦传输 | 非 loopback master 无 TLS 拒绝启动 | `extensions/federation/config.go` |
| gRPC | 50051 mTLS；证书由 CA 签发 | `cmd/kernel/main.go` `VerifySignature` |
| run 模式配置 | `kernel.ini` / `agent.ini` 加密；明文与 `.enc` 同时存在则 fail-closed | `internal/securemode/controller.go`、`internal/agent/securemode.go` |
| kernel 二进制 | TPM 密封 SHA-256，不匹配拒绝启动；守卫失败后心跳带 `secure_mode_halt` | `internal/securemode/kernel_binding.go`、`cmd/kernel/main.go` |
| agent 二进制 | 代码已密封 `agent.ini.bin.tpm`，不匹配 fail-closed | `internal/agent/securemode.go` `verifyAgentBinary` |
| 算法常量对照值 | 期望摘要冻结在源码里，不从运行中的常量反推 | `internal/integrity/algo.go` `expectedAlgoDigest` |

## 发现

### I-1 评估签名只签不验

`Signer.Sign` 会给 `AssessmentResult` 写 HMAC。全仓库对 `Verify` 的调用只出现在 `internal/integrity/integrity_test.go` 和 stub。生产路径没有调用。

`latest-assessment.json` 由 `WriteDashboardReport` 直接 `json.Marshal` 后落盘，文件本身没有签名字段，读回时也不验。

影响：能写该文件的进程可以改展示分数。红队已演示主 kernel root 改这个文件；CLI 重算会覆盖，但在重算前展示是脏的。

证据：`internal/integrity/sign.go:95-124`，`internal/persistence/persistence.go:332-348`。

### I-2 评估 HMAC 不覆盖检查明细

`canonicalPayload` 只拼 host、时间、总分、是否可接受、阈值、五个域分、SPC 分和 **检查条数**。不包含每条检查的 Passed/Delta/Detail，也不包含配置哈希。

影响：即便以后接上 `Verify`，改检查明细、保持条数和总分不变，签名仍然通过。

证据：`internal/integrity/sign.go:84-93`。

### I-3 签名密钥在磁盘上，不在 TPM 里

评估签名密钥是 `ASSCOR-assessment-key`，命令 HMAC 密钥是 `ASSCOR-hmac-key`。两者都是普通文件。root 可以换密钥再签。再叠加 I-1，换密钥甚至不是改展示分数的必要条件。

证据：`internal/integrity/sign.go:62-77`，`internal/commander/commander.go:94-149`。

### I-4 算法完整性失败只记日志

`integrity.VerifyAlgo()` 失败时，`main` 打错误日志后继续启动。`[integrity] verify_algo = false` 会让 `VerifyAlgo` 直接返回 true。反调试默认关，打开后也只 `Warn`，不退出。

影响：运行中或启动时改 SSAM/Prism 默认常量，进程不会因此停止。节点 root 改的是 **配置权重** 不是这份冻结常量；配置权重没有单独的签名。

证据：`cmd/kernel/main.go:421-432`，`internal/integrity/algo.go:55-64`。

### I-5 TPM 不绑定 PCR，也没有远程证明

`CreatePrimary` / `CreateKeyWithSensitive` 的 PCR 选择是空的。unseal 只证明“还是这块 TPM、还知道 auth”，不证明启动链、内核 cmdline 或固件没变。agent/kernel 二进制哈希是软件自己算完再密封，不是 PCR extend。

证据：`internal/securemode/tpm_linux.go:74`、`:84`。

### I-6 agent 哈希上报后没有人核

`SecureModeReport.AgentHash` 已写入心跳。kernel/comms 没有读取、保存或与登记值比较。实验室 agent 也不是 `-tags securemode` 构建，本地二进制绑定不会生效。

影响：替换未启用 securemode 的 agent 二进制，kernel 看不到。

证据：`api/v1/asscor.pb.go` `AgentHash`；`internal/agent/securemode.go` 赋值；`internal/comms/services.go` 不消费该字段。

### I-7 联邦签名证明的是发送者，不是测量

report HMAC 覆盖 body。持有该 `node_id` 密钥的一方可以提交任意 `avg_ssam`。节点 root 改权重后重新计算再上报，签名是合法的。主 kernel 不把 host facts 重算成分数来核对 `avg_ssam`。

证据：`extensions/federation/master.go` `verifySignature` 只验 HMAC，不验分数与事实是否一致。

### I-8 扩展包校验可被空校验和跳过

`ExtensionSpec.VerifyIntegrity` 在 `Source.Checksum == ""` 时返回 nil。安装路径会调用它，但清单不写校验和就等于不验。

证据：`internal/extmgr/extension_spec.go:320-323`，调用点 `extension_installer.go:57`、`:169`。

### I-9 评估日志没有哈希链

`WriteAssessment` 把记录 append 到 jsonl。没有前一条哈希，也没有签名。删掉或改掉中间一行，文件自己证明不了。

证据：`internal/persistence/persistence.go:306-315`。

### I-10 停机信号是下一次心跳，不是立即切断

kernel 完整性失败会 `MarkAgentsHalted()`，心跳响应带 `secure_mode_halt`。agent 要等到下一次心跳才停。没有到 agent 的推送通道。窗口等于心跳间隔。

证据：`cmd/kernel/main.go` `OnIntegrityFailure`，`internal/comms/services.go` `AgentsHalted`，`internal/agent/securemode.go` `handleSecureModeResponse`。

## 不成立的指控

- “命令可以无签名执行”：不成立。无签名或 HMAC 失败直接拒绝。
- “联邦 report 仍可无签名重放”：在配置了 write/node secret 之后不成立。空 secret 的 legacy 模式仍跳过签名，那是未配置，不是验签被绕过。
- “加密配置可以被静默改回明文”：不成立。run 模式明文与 `.enc` 并存会 fail-closed。持有管理口令的退出是显式操作。

## 2026-12-07 更新

I-5 已补 PCR 绑定：默认 PCR 7，`ASSCOR_TPM_PCRS` 可配；PCR 变化后 unseal 失败。远程证明（AK quote）仍未做，故仍是部分修复。

## 优先级（只排序，不修）

| 优先级 | 项 | 原因 |
|---|---|---|
| P0 | I-1、I-2 | 分数展示文件和签名覆盖面都保护不住结果本身 |
| P1 | I-3、I-4、I-6、I-7 | 密钥与算法检查可被同机 root 或合法节点密钥绕开；agent 哈希无人核 |
| P2 | I-5、I-8、I-9、I-10 | PCR/远程证明、空校验和、日志链、停机延迟 |

## 边界

本次没有改代码，没有在实验机上再做篡改复现。I-1 的文件改写以 2026-11-30 红队记录为准，代码路径与该记录一致。
