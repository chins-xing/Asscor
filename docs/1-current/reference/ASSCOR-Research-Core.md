# ASSCOR 分支策略（2026-11-30 生效）

**分支名**：`ASSCOR-Research-Core`（ARC）、`main`

## 角色

| 分支 | 职责 | 禁止 |
|---|---|---|
| `main` | **只做加固与修复**：安全修复、缺陷修复、部署/兼容性修复 | 新功能、研究原型、SRD-DYN、整包 ARC 同步 |
| `ASSCOR-Research-Core` | **修改与新功能**：拓扑、SRD-DYN、研究原型、架构演进 | 把未验证的研究代码直接当产品基线 |

## 同步方向

1. **修复：main → ARC**
   - 加固/修复先提交到 `main`（或从 ARC 的修复提交 cherry-pick 到 main），再同步到 ARC；
   - 同步是逐提交/逐文件，不做 `git push . ARC:main` 或整体 merge。
2. **新功能/修改：ARC → main 仅经晋升**
   - ARC 的新功能默认只留在 ARC；
   - 只有通过下方晋升门禁、且用户明确点名“可以进 main”的模块，才允许以**最小改动**移植。
3. **SRD-DYN 仅属于 ARC**
   - SRD-DYN 代码、设计与验证文档不得出现在 `main`；
   - main 的 `OPEN_ITEMS`/README 不链接这些 ARC-only 文档。

## ARC → main 晋升门禁（全部满足）

1. **完整验证**：
   - `go test ./...`（默认 tags）；
   - 所有相关 build tags 的构建矩阵（engine/comms/cti/spc/federation/securemode/…）；
   - `scripts/check-doc-refs.sh` = `DANGLING: 0`；
   - 受影响模块在 dl360gen9 或等价真实环境完成集成验证；
   - 记录命令、环境、结果、回滚点。
2. **多次审计**：
   - 至少一次独立审计（非实现者本人）；
   - 高风险模块（securemode/federation/scoring）至少两轮独立复核；
   - 审计结论必须写进 `docs/3-audits/`，不接受口头通过。
3. **文档与代码一致**：
   - 设计文档、验证记录、未完成项清单同步更新；
   - 不把 root 边界、TPM/PCR 未覆盖等已知限制写成“已保证”。
4. **可回滚**：
   - 明确回滚 commit/二进制/配置；
   - main 上不引入无法回滚的 schema/协议破坏。
5. **用户点名**：
   - 新功能进入 main 前，用户明确指定模块/范围。

## 底座一致性

- `main` 与 ARC 的 ASSCOR 底座（kernel/engine/model/checks/config/agent/commander/attest/securemode/api/pluginsdk/optional/deploy/scripts）保持一致；
- 研究线改动过的底座文件留在 ARC，登记到 `scripts/main-base-drift-manifest.txt`，清单外路径必须逐字节一致；
- docs 结构可共享，但 **SRD-DYN 相关文档例外：只在 ARC**。

## 回滚记录（2026-12-08）

`main` 上一度混入 Secure Mode TPM 新功能（21 个提交，`698854b`…`2d2abe1`），违反“main 只做加固与修复”。已于 2026-12-08 在 `main` 上以 revert 方式回滚：

| 回滚提交 | 内容 |
|---|---|
| `50aa329` | Block B（`fdff851`…`2d2abe1`，18 个提交）：PCR 密封、持久 AK、quote evidence、attestation policy/registry/verifier、评估与命令密钥 TPM 密封、TPM 设计文档 |
| `be4d87d` | Block A（`698854b`/`a9d9c5a`/`813cbed`）：kernel 与 agent 强制 TPM 绑定、kernel 哈希绑定、白皮书 TPM 章节 |

约束：

- `main` 的 `internal/securemode`、`internal/agent`、`internal/commander`、`internal/integrity`、`cmd/kernel`、`extensions/federation`（`snapshot.go`/`types.go`）与 ARC 的差异是**有意**的，不得由 `main` 反向同步到 ARC；
- 两个回滚提交只存在于 `main`，ARC 保留全部 TPM 实现；
- 回滚后验证：`go build ./...` 通过；`go test -tags securemode ./internal/securemode ./internal/agent`、`-tags commander ./internal/commander`、`-tags integrity ./internal/integrity`、`-tags federation,engine ./extensions/federation` 全部通过；`scripts/check-doc-refs.sh` 为 `DANGLING: 0`；
- TPM 能力若要重新进入 `main`，必须逐模块走“ARC → main 晋升门禁”，不允许再次整包同步。

## 检查

```bash
# main 不得含 SRD-DYN
git ls-tree -r --name-only main | grep -E 'internal/srddyn|SRD-DYN|SRD_DYN'
# 应无输出

# 底座一致性（在 ARC 工作区跑，默认对照 main；清单必须显式传入，否则只报漂移面不做登记核对）
MANIFEST=scripts/main-base-drift-manifest.txt bash scripts/check-main-base-consistency.sh
# 期望 => 黄（exit 3）：清单外逐字节一致，清单内 N 条有意差异且两侧都与登记一致
# 反向检查（在 main 工作区）：BASE_REF=ASSCOR-Research-Core MANIFEST=scripts/main-base-drift-manifest.txt bash scripts/check-main-base-consistency.sh
# 退出码：0=绿（清单已空、两侧完全一致）3=黄（仅清单内有意差异）1=红（清单外漂移或登记失效）

# 文档引用
bash scripts/check-doc-refs.sh
```
