# Secure Mode TPM 强制绑定验证（2026-11-30）

## 要求

Secure Mode 必须使用 TPM 保证安全，并强制绑定 TPM；无 TPM 时不得退化为纯密码模式。

## 实现

| 文件 | 作用 |
|---|---|
| `internal/securemode/tpm_linux.go` | TPM2 seal/unseal（`go-tpm` legacy API，SRK 下创建 sealed KeyedHash） |
| `internal/securemode/tpm_other.go` | 非 Linux fail-closed stub |
| `internal/securemode/tpm_controller.go` | `EnableTPM`、sealed blob 读写、常量时间校验 |
| `internal/securemode/controller.go` | Enter/Unlock/Exit/SetPassword/Startup 强制 TPM 校验 |
| `cmd/kernel/securemode_on.go` | 启动时 `EnableTPM()`，无 TPM 直接失败 |

- 密封对象属性：`fixedTPM | fixedParent | userWithAuth`；
- sealed blob：`<data_dir>/securemode.tpm`，0600；
- 每次 Enter/Unlock/Exit/SetPassword 都要 unseal 并与密码做常量时间比较；
- run 模式重启缺少 sealed blob 时拒绝启动；
- agent 侧：`agent.ini.tpm` 绑定 ephemeral 密码，解锁/退出/轮换/自恢复前 unseal 校验。

## 验证

### 本地

```text
ok github.com/chins-xing/asscor/internal/securemode   (securemode tag)
ok github.com/chins-xing/asscor/internal/agent        (securemode tag)
ok github.com/chins-xing/asscor/cmd/kernel            (securemode tag)
PASS TestTPMRequiredWithoutBinderFailsClosed
PASS TestControllerTPMBindingEnterUnlockExit
PASS TestStartupRunRequiresSealedTPMBlob
PASS TestSetPasswordResealsTPM
PASS TestAgentTPMBindingBootstrapAndUnlock
PASS TestAgentTPMRequiredFailsClosed
PASS TestInitSecureModeTPMFailureFailsClosed
```

### Linux / 真实 TPM 命令

dl360gen9 无硬件 TPM（`/dev/tpm*` 不存在），使用 `swtpm` 软件 TPM：

```text
swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm-state \
  --server type=unixio,path=/tmp/swtpm.sock \
  --ctrl type=unixio,path=/tmp/swtpm.ctrl \
  --flags not-need-init,startup-clear --daemon

ASSCOR_TPM_PATH=/tmp/swtpm.sock ./securemode-tpm.test -test.run TestRealTPMSealUnseal
PASS TestRealTPMSealUnseal
```

同时通过：

```text
GOOS=linux GOARCH=amd64 go build -tags securemode ./internal/securemode
GOOS=linux GOARCH=amd64 go build -tags securemode,... ./cmd/kernel
```


## 内核二进制哈希绑定

- 首进运行模式 seal `SLSA?`（实际为 SHA-256）到 `securemode-kernel.tpm`；
- 启动/进入前 `verifyKernelLocked` 对比当前 `os.Executable()` 哈希；
- 运行中 `StartKernelIntegrityGuard` 周期校验，失败回调 main 停止 kernel；
- 管理密码可 `RebindKernel`。

测试：

```text
PASS TestKernelBindingMismatchRequiresAdmin
PASS TestKernelIntegrityGuardFiresOnMismatch
PASS TestRealTPMKernelBinding   (swtpm)
```

## PCR 绑定（2026-12-07）

- `tpm_linux.go` 现在默认把密封对象绑定到 **PCR 7,11,14**（Secure Boot / kernel boot / shim-MOK），通过 `ASSCOR_TPM_PCRS` 覆盖：
  - 默认：`7,11,14`
  - 自定义：`0,7` 等逗号列表
  - 关闭：`off` / `none` / `0`
- 密封使用 TPM policy session（`PolicyPCR` + `PolicyGetDigest`），对象属性含 `FlagAdminWithPolicy`；旧的无 PCR blob 仍按 legacy 格式 unseal。
- 实测（swtpm）：
  - `ASSCOR_TPM_PCRS=7`：`TestRealTPMSealUnseal`、`TestRealTPMKernelBinding` PASS；
  - `ASSCOR_TPM_PCRS=23`：`TestRealTPMPCRPolicyRejectsChange` 先 seal，再 extend PCR 23，unseal 被拒绝（PASS）。
- 这不是远程证明：PCR 证明的是本机启动度量与密封时一致，仍没有 AK quote/verifier。

## 应用密钥 TPM 化（2026-12-07）

- `ASSCOR_TPM_KEYS=1` 时，评估签名密钥走 `securemode.LoadOrCreateTPMKey`：
  - 已有 `<key>.tpm`：unseal 后使用；
  - 只有旧明文密钥：读取、密封、删除明文（迁移）；
  - 都没有：生成 32 字节随机密钥并密封。
- TPM 不可用/解密失败时**不生成新密钥**，签名保持禁用（fail-closed），避免静默换钥。
- 命令 HMAC 密钥同样接入：`LoadOrCreateTPMStringKey` / `SealTPMStringKey`，旧明文迁移，轮换后重新 seal。未设置 `ASSCOR_TPM_KEYS=1` 时仍保持原文件行为。

## TPM quote evidence（2026-12-07）

- `tpmBinder.Attest(nonce, pcrs)` 在 SRK 下创建临时 AK（restricted signing），对 `nonce` + 选定 PCR 生成 `TPM2_Quote`，返回：
  - `quote`（TPM2B_ATTEST）
  - `signature`（TPMT_SIGNATURE）
  - `ak_public`（TPM2B_PUBLIC）
  - `pcrs`（PCR 值）
- 实测（swtpm，PCR 7）：
  - `TestRealTPMAttestQuote` PASS：quote/signature/AKPublic 非空，PCR 7 长度 32；两次 quote 的 AKPublic 相同；`VerifyAttestation` 通过，错误 nonce 被拒绝；策略验签通过，错误 AK/PCR 被拒绝。
- AK 持久化：`ASSCOR_TPM_AK_PATH`（默认 `/var/lib/asscor/securemode-ak.tpm`）；同一设备多次 quote 公钥相同，测试已验证。
- 新增 `VerifyAttestation`：用返回的 AK 公钥验 RSA 签名，并校验 nonce、PCR 选择、PCR 摘要。错误 nonce 实测被拒绝。
- 新增本地 verifier `AttestationPolicy`：固定 AK 公钥哈希 + 期望 PCR 值；`Verify` 先验签/nonce/PCR 摘要，再比对 pinned AK 与参考 PCR。策略可 `Save`/`Load`（0600），并支持 Ed25519 `SignPolicy`/`VerifyPolicySignature`（篡改参考值会失败）。
- 新增 AK 证书签发/校验：`IssueAKCertificate` 用部署 CA 为 quote AK 签 X.509；`VerifyAKCertificate` 验证链并比对 AK 公钥。
- 新增本地 AK registry：`Register` 验签后登记 AK 哈希/证书哈希；`Revoke` 标记吊销；`VerifyRegistered` 要求已登记、未吊销、证书匹配；JSON 持久化 0600。
- 新增 `Verifier`：组合 `AttestationPolicy` + `AKRegistry`，提供 `Verify` 与 `POST /verify` handler（1MiB body）。handler 支持 mTLS 客户端证书 SHA-256 白名单（`AllowedClientFingerprints`）；为空时仍未认证，生产必须设置或置于认证代理后。
- 边界：registry 是本地权威，verifier 只是库/端点原语，仍没有参考值分发/吊销传播。

## 联邦上报

`NodeReport` 增加 `kernel_hash` 与 `integrity_error`，节点上报主 kernel 可见。
agent 配套（2026-12-07）：

- 首次进入 run 模式时，除密封 ephemeral 密码外，再把 agent 二进制 SHA-256 密封到 `agent.ini.bin.tpm`；
- 加密态启动必须 unseal 并比对当前可执行文件，哈希不符则 fail-closed；
- `securemode_rebind` 在校验口令后重封当前二进制；
- 心跳 `SecureModeReport.agent_hash` 上报二进制哈希；
- kernel 完整性守卫失败时 `MarkAgentsHalted()`，下一次心跳 `secure_mode_halt=true`，agent 停止。已注册命令 `securemode_halt` 同样停机。

测试：`TestAgentBinaryBindingRejectsReplacement`、`TestSecureModeHaltStopsAgent`。

实验容器没有 TPM，不能把现有 agent 直接换成 `-tags securemode` 二进制，否则会 fail-closed 停报。落地步骤是给 agent 提供 `ASSCOR_TPM_PATH`（swtpm 或硬件 TPM）后再替换二进制。


## 边界

- 未绑定 PCR/远程证明：只保证“同一 TPM 才能 unseal”，不证明启动链完整；
- 无硬件 TPM 实测，仅 swtpm；硬件 TPM 需在目标机补跑；
- TPM 丢失/更换后无法自动恢复，需要显式恢复流程；
- `ASSCOR_TPM_PATH` 用于测试/无硬件环境，生产应使用硬件 TPM；
- TPM 绑定的是解锁凭据，文件加密仍是 AES-256-GCM + argon2id。

## 复现

```bash
go test -tags securemode ./internal/securemode
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -tags securemode \
  -o build/securemode-tpm.test ./internal/securemode
# 在 Linux 目标机启动 swtpm 后：
ASSCOR_TPM_PATH=/tmp/swtpm.sock ./securemode-tpm.test \
  -test.run TestRealTPMSealUnseal -test.v
```
