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

## 联邦上报

`NodeReport` 增加 `kernel_hash` 与 `integrity_error`，节点上报主 kernel 可见。
**未完成**：主 kernel 触发后跨节点停止、节点 kernel 带动 agent 停机的分布式链路。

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
