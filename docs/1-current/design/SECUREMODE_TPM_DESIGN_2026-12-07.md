# Secure Mode TPM 设计基线（2026-12-07）

## 来源

- [TCG TPM 2.0 Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)：TPM 2.0 的密钥层级、密封对象、policy session。
- [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html)：PCR 绑定、`--tpm2-pcrs`、`--tpm2-public-key` 签名策略、PCR 7/11/14 的用途。
- [Keylime Attestation Security](https://keylime.readthedocs.io/en/latest/design/security.html)：measuring environment / certifying environment、TPM quote、EK/AK 身份。
- [SPIFFE/SPIRE ADR](https://microsoft.github.io/identity-spiffe/decisions/002-spiffe-not-custom-mtls/)：工作负载身份与短期证书轮换（作为对照，不直接用于 TPM 密封）。

## 设计基线

### 1. 信任根与密钥层级

成熟设计不是“把密码直接塞进 TPM”，而是：

1. **EK** 作为平台身份根，通常带厂商证书；
2. **SRK** 在 owner 下创建，作为存储根；
3. **AK** 作为证明身份，签发 quote；
4. 应用密钥由 TPM 生成或密封，经 SRK 保护。

ASSCOR 当前：

- SRK 在 owner 下创建，使用 `FlagFixedTPM | FixedParent | SensitiveDataOrigin | UserWithAuth | Restricted | Decrypt | NoDA`；
- 没有 EK 证书校验，没有 AK 创建/持久化；
- 密码和二进制哈希直接作为 sealed data，不是应用密钥层级。

### 2. PCR 绑定

systemd 的建议组合是 **PCR 7（Secure Boot policy）+ 11（kernel boot）+ 14（shim/MOK）**；不建议直接绑 0/2（固件代码/外接代码，更新频繁且已被间接覆盖）。

ASSCOR 当前：

- 默认 `ASSCOR_TPM_PCRS=7,11,14`；
- 可选 `0,7` 等列表；`off` 关闭；
- 使用 `SessionPolicy` + `PolicyPCR` + `PolicyGetDigest`，密封对象 `FlagAdminWithPolicy`；
- 旧的无 PCR blob 仍按 legacy 格式 unseal。

限制：

- 是本地 unseal policy，不是远程证明；
- 没有 event log，无法解释“哪个组件导致 PCR 变化”；
- PCR 变化（固件/内核更新）后必须重新密封，没有签名策略的平滑更新。

### 3. 更新策略：签名 PCR 策略

systemd 的 `--tpm2-public-key` 允许把密钥绑定到“由某个公钥签名的 PCR 策略”，固件/内核更新时只换签名，不必重新 enroll。

ASSCOR 当前没有：

- 没有策略签名公钥/签名文件；
- 更新后只能 `mode rebind`（kernel）或重新 bootstrap（agent）。

这是下一步最值得补的设计，因为它同时解决“安全更新”和“可用性”。

### 4. 远程证明

Keylime 的模型是：

- measuring environment 记录 UEFI/IMA/PCR；
- certifying environment（TPM）用 AK 对 nonce + PCR 做 quote；
- verifier 用 EK/AK 证书和参考值判断。

ASSCOR 当前：

- 只有本地 `Unseal`，没有 `Quote`；
- `kernel_hash` / `agent_hash` 是软件自报，不是 TPM quote；
- 没有 verifier、参考值库、nonce 挑战。

因此当前只能证明“同一 TPM + PCR 未变”，不能向远端证明启动链。

### 5. 应用密钥

审计 I-3：评估签名密钥、命令 HMAC 密钥仍是普通文件。成熟设计应：

- 用 TPM 生成/密封数据密钥；
- 文件只保存 TPM sealed blob；
- root 换文件不能直接换密钥；
- 轮换时重新 seal，并保留旧密钥解密窗口。

ASSCOR 尚未实现。

### 6. 失败与恢复

- 无 TPM：fail-closed；
- PCR 不匹配：unseal 失败；
- 固件/内核更新：需显式 rebind/re-enroll；
- TPM 丢失/更换：无自动恢复，需要恢复流程；
- 不应把“unseal 成功”表述为“启动链可信”。

## 当前实现映射

| 层 | 成熟设计 | ASSCOR 当前 | 差距 |
|---|---|---|---|
| 平台身份 | EK + 证书 | 无 EK 证书校验 | 无平台身份证明 |
| 证明身份 | AK + quote + verifier | 持久 AK、quote evidence、本地验签、pinned 策略、策略签名、AK 证书、registry/吊销、Verifier/HTTP handler、mTLS 客户端白名单 | 无参考值分发/吊销传播 |
| 存储根 | SRK | SRK（owner） | 基本一致 |
| 密封策略 | PCR policy + signed policy | PCR policy | 无签名策略 |
| PCR 选择 | 7/11/14 | 默认 7/11/14 | 已对齐 |
| 应用密钥 | TPM 生成/密封 | 评估签名密钥、HMAC 密钥均可 TPM 密封（`ASSCOR_TPM_KEYS=1`） | 已支持，需部署启用 |
| 更新 | 签名策略/重新 enroll | rebind/re-bootstrap | 无平滑更新 |
| 事件日志 | UEFI/IMA log | 无 | 无法解释 PCR 变化 |
| 恢复 | 显式恢复流程 | 显式 rebind | 有，但无策略 |

## 实施优先级

1. **P0：应用密钥 TPM 化**（I-3）。先做评估签名密钥和命令 HMAC 密钥的 sealed blob，保留旧文件迁移路径。
2. **P1：签名 PCR 策略**。引入策略公钥/签名文件，更新固件/内核后不重新 enroll；这是可用性与安全的平衡点。
3. **P1：AK + quote + nonce**。已做持久 AK 和本地 quote evidence；仍需 AK 证书/注册、verifier 与参考值，未完成前不要宣称远程证明。
4. **P2：event log**。记录 PCR 扩展事件，至少能解释启动链变化。
5. **P2：EK 证书校验**。用于平台身份绑定，不是密封的前置条件。

## 取舍

- 默认 PCR 7/11/14 比只绑 7 更严格，但固件/内核更新后必须重新密封；没有签名策略时这是运维成本。
- 远程证明需要 verifier 和参考值，单机 TPM 只能做本地策略；不要用“密封成功”代替“证明”。
- 应用密钥 TPM 化会引入启动顺序和恢复复杂度；先做签名密钥，再做 HMAC 密钥。
- TPM 是本地根，不是网络身份；节点间身份仍应由 mTLS/SPIFFE 类机制承担。

## 验证

```text
ASSCOR_TPM_PATH=/tmp/swtpm-asc.sock (default PCRs 7,11,14)
  TestRealTPMSealUnseal        PASS
  TestRealTPMKernelBinding     PASS

ASSCOR_TPM_PCRS=23
  TestRealTPMPCRPolicyRejectsChange PASS
```

PCR 变化后 unseal 失败，证明策略绑定生效。
