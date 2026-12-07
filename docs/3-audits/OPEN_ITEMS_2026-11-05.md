# 未完成项总览（2026-11-27 结案）

> **范围说明（2026-11-30）**：本文只统计 2026-11-27 结案时的旧欠账，`open=0` 不代表新路线图完成；LayeredGraph、Secure Mode TPM 等后续工作见各自专题文档；SRD-DYN 仅属于 ARC，main 不含其代码/文档。

> **当前 open 项：13。** 其中 2026-11-27 旧欠账仍为 0（3 项完成、5 项延后、2 项接受/不做）；
> 2026-12-07 信息完整性与防篡改审计新增 **I-1～I-10 共 10 项未关闭**；2026-12-08 分支资产清点新增 **M-1、M-2、M-4 共 3 项未关闭**（M-3 已于 2026-12-08 修复）。延后项不是“已实现”，触发条件满足时重新开项。

## 结案决定（剩余 10 项）

| ID | 类别 | 处置 | 说明 / 重新开项触发条件 |
|---|---|---|---|
| A1 | 微内核 | **部分推进/延后** | collector 已具备进程模式试点（`fa08dfa`，`collector,collector_proc`）；其余模块迁移仍需选型/端口/证书与部署改造。**v2.4 微内核里程碑**继续 |
| A3 | 微内核 | **延后** | 当前 RPC ~15ms/次、30 节点无压力。**节点 >100 或单次 RPC >50ms** 时做多路复用/并发池 |
| A5 | 微内核 | **延后** | 纯逻辑拆独立 module 与 A7/L-2 同批。**发布体积目标或打包重构启动**时处理 |
| A7 | 内核 | **延后** | 当前 full 22MB 可接受。**发版瘦身批次**统一处理动态插件/单协议/可选二进制拆分 |
| B1 | 研究 | **延后** | 跨环境 ROC 需第二拓扑（VLAN-aware）与 8 轮随机事实；**拓扑 B 就绪**后重开 |
| B2 | 研究 | **延后** | AUC 深化依赖多跳 ACL 与风险真值数据；**真值数据集就绪**后重开 |
| B3 | 安全边界 | **接受** | demo 为 token+HTTP；D-01 已 fail-closed 兜底。生产部署需 mTLS，按部署项处理，不再作为代码未完成项 |
| B4 | 环境 | **关闭（不做）** | lab 已停机，HMAC 下发属部署配置；agent 代码路径已支持 `hmac_key_file`/env |
| B5 | 可选 | **关闭（不做）** | securemode 审计可用“不含 securemode tag 的 agent”构建替代，非产品缺陷 |
| L-2 | 架构 | **延后** | 大包拆分与 A5/A7 同属长期重构；**打包重构启动**时统一评估 |

## 2026-12-07 完整性审计新增（未关闭）

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| I-1 | 完整性 | **未修复** | 评估结果只签名不验签；`latest-assessment.json` 无签名字段 | `INTEGRITY_TAMPER_AUDIT_2026-12-07.md` I-1 |
| I-2 | 完整性 | **未修复** | 评估 HMAC 只覆盖总分/检查条数，不覆盖检查明细 | 同上 I-2 |
| I-3 | 密钥 | **部分修复（需启用）** | `ASSCOR_TPM_KEYS=1` 时评估签名密钥与命令 HMAC 密钥均可 TPM 密封，旧明文自动迁移、轮换重新 seal；未启用仍用文件 | 同上 I-3；`key_store.go`、`commander.go` |
| I-4 | 算法 | **未修复** | 算法常量校验失败只记日志；`verify_algo=false` 可关闭 | 同上 I-4 |
| I-5 | TPM | **部分修复** | PCR 绑定、持久 AK、quote、本地验签、pinned 策略、AK 证书、registry/吊销、Verifier/HTTP handler（mTLS 客户端白名单）；仍无参考值分发/吊销传播，不是平台身份远程证明 | 同上 I-5；`SECURE_MODE_TPM_VALIDATION_2026-11-30.md` PCR/quote 节 |
| I-6 | Agent | **未修复** | `agent_hash` 上报后 kernel 不保存、不比对 | 同上 I-6 |
| I-7 | 联邦 | **未修复** | 联邦 HMAC 证明发送者，不证明 `avg_ssam` 与 host facts 一致 | 同上 I-7 |
| I-8 | 扩展 | **未修复** | `Source.Checksum` 为空时安装校验直接跳过 | 同上 I-8 |
| I-9 | 日志 | **未修复** | 评估 jsonl 无哈希链/签名，删改中间行不可发现 | 同上 I-9 |
| I-10 | 停机 | **未修复** | kernel 完整性失败后 agent 等下一次心跳才停 | 同上 I-10 |

## 2026-12-08 分支资产清点新增（未关闭）

清点基线：`main` = `6ddcb2f`、ARC = `7bb202a`，分叉点 `df8342e`（2026-09-12）。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| M-1 | 分支治理 | **未修复** | 「同步自 ARC」的 118 个提交是重写副本而非 cherry-pick：同一修复在两边是两套 hash（方向① 审计修复在 ARC 是 15 个提交，在 main 是 `81c27bb` 单个 squash），git 无法判定等价，双线会复利分叉 | `git log --format=%s ASSCOR-Research-Core..main`（179 个独有提交中 118 个含「同步自」） |
| M-2 | 分支治理 | **未修复** | main 未跟进 ARC `ef5e6d6` 的文档 taxonomy 迁移：ARC 已删除的旧目录（`audits` 82 个、`asscor-architecture-review` 20 个、其 `-zh` 20 个、`superpowers` 3 个）与 29 个根平铺 md 仍在 main，合计约 154 个遗留文件；平铺的《工程实现白皮书》与 `1-current/whitepapers/` 下的副本两处并存。`check-doc-refs.sh` 报 0 不代表干净——无人引用就没有悬空 | 两分支 `docs` 目录二级计数 |
| M-3 | 分支治理 | **已修复**（2026-12-08） | 门禁脚本 `scripts/check-main-base-consistency.sh` 与 `scripts/main-base-drift-manifest.txt` 已进 main；登记 77 条（25 条既有 + 52 条新增：36 条 TPM 回滚、16 条 SRD-DYN）。实跑 `=> 黄`（exit 3）：清单外漂移 0、登记失效 0、77 条两侧均与登记一致。同时修掉反向检查把 ARC/main 读反的假红——修复前从 main 工作区跑会报 76 条「登记失效」，现与正向逐条一致 | 正向（ARC 工作区）与反向（main 工作区）两次实跑；`MANIFEST=... bash scripts/check-main-base-consistency.sh` |
| M-4 | 分支治理 | **未修复** | ARC 的 `304bbd6`（edgefactor 观测链）、`e2cca02`（模块联动）、`4c1ab06`（同名双条目重复计分）、`3175f5d`（D-07/A14/A17）等改动没进 main，也没有登记表；同名文件差异：`engine/assessor.go` +63、`engine/ssam/adapter_engine.go` +53、`config/configs_templates_test.go` +304/−27、`persistence/persistence_test.go` +110、`.gitignore` +86 | `git diff --numstat main ASSCOR-Research-Core` |

## 完成统计

- 已完成 / 已验证：**33 项**
- 接受风险：1 项（B3）
- 关闭（不做）：2 项（B4、B5）
- 延后（带触发条件）：7 项（A1、A3、A5、A7、B1、B2、L-2）
- 分支治理：4 项（M-1～M-4），已修复 1 项（M-3）
- **open：13**（旧欠账 0 + 2026-12-07 完整性新增 10 + 2026-12-08 分支治理新增 3）

---

## 已完成 / 已验证（33 项）

| ID | 事项 | 结论 |
|---|---|---|
| A9 | 扩展点数量文档核对 | **已验证后修正**：早期 89 计数漏算 `engine.*` 动态注册；C4 复核为 **96**（90 平台 + 6 生命周期），README 已更新 |
| D1 | 拓扑停机 + asc 池 46 资源 `onboot=0` | 已完成（进程隔离 v0.4 仅在快照中） |
| A12 | legacy 路径边因子硬编码 | **已完成**（`6cc0f3e`）：`legacyDefaultCustomFactors` 改读 `cfg.EdgeFactors`，5 个字面量移除；engine/assessor/edgefactor 测试全绿 |
| A13 | `[resilience] aci_*` 死配置 | **已完成**（`6aa0069`）：删除 7 个从未被消费的字段/解析/校验与 config.ini 段；`[resilience.circuit]` 保留 |
| D-07 | gRPC 客户端明文回退 | **已完成**（`3175f5d`）：`AllowInsecure` 默认 false，TLS 关闭时拒绝明文；新增测试 |
| A14 | EF-3FA 硬编码 0.82 | **已完成**（`3175f5d`）：`EdgeFactors.ThreeFactorFailure` + `[edge_factors] three_factor_failure`；SSAM/legacy 均读配置 |
| A17 | CTI 系数/间隔硬编码 | **已完成**（`3175f5d`）：`[cti] coefficient` / `update_interval_min`，含校验；基础系数用于运行时扣减 |
| A18 | 研究引擎默认参数硬编码 | **已完成**（`31069e8`）：`predictor.Params`/`attackerstate.Params` + `NewEngineWithParams`；engagement 已有 `PlannerParams`；默认值集中在 `DefaultParams`，并有覆盖测试 |
| A15 | ATT&CK 15 技术转移矩阵硬编码 | **已完成**（`bf1e0df`）：支持 `[attck] transition_matrix_file` JSON 覆盖，校验后合并；非法文件回退默认并告警 |
| A16 | SPC 影响权重硬编码 | **已完成**（`48438eb`）：`[spc] impact_cvss/epss/kev_weight、subtech_growth、apt_growth、poc_factor`；默认值不变 |
| C1 | main 文档 18 处悬空链接 | **已完成**（main `9475168`）：更新到现有文档/目录或标注历史数据未迁移；`check-doc-refs.sh` 在 main 为 0 |
| C2 | WHITEPAPER_GAP_ANALYSIS 三条过时 | **已完成**（`09a1dc9`）：新增 2026-11-22 复核记录，CTI/delegation/ATT&CK 乘数三条关闭并附代码证据 |
| C4 | 扩展点执行清单 | **已完成**（`e76a59f`）：生成全量清单；实际 **96** 点（90 平台+6 生命周期），**90** 有执行者、**6** 仅注册；README 计数已修正 |
| C3 | TECHNICAL_DEBT_BACKLOG 遗留项 | **已完成（复核）**（`09a1dc9`）：M-4 缓解、M-6/L-6 关闭、L-1 部分关闭；L-2 与 RC-M4（A18）继续跟踪 |
| D-01 | 联邦鉴权 fail-open | **已完成**（`aeb1ccc`）：master 非 loopback 且 token 空时拒绝启动；`config_test.go` 覆盖 |
| D-02 | NaN 配置绕过 | **已完成**（`aeb1ccc`）：`validateRanges` 对 weights/threshold/threat/ACI/edge/delta/confidence/SPC/ATT&CK 全部拒绝 NaN/Inf；回归测试 |
| D-03 | gRPC 无角色隔离 | **已完成（Agent 侧）**（`aeb1ccc`）：Agent 证书按指纹绑定只允许访问自身 host；运维证书仍跨主机（角色分离留后续） |
| D-04 | 注册任意 host_id | **已验证**：`BindAgentCert` 已保证一证书一 host；新增 host 仍依赖人工签发（provisioning 可再加） |
| D-05 | CTI 无上限读取 | **已完成**（`aeb1ccc`）：`LimitReader(32 MiB)` |
| D-06 | 联邦 HTTP 缺超时 | **已完成**（`aeb1ccc`）：Read 15s / Write 30s / Idle 60s |
| A11 | `level4_override` 无条件覆盖 | **已完成**（`d635197`）：仅 `compliance_framework` 含 Level 4/等保四级时应用；Level 3 默认用 `[edge_factors]` 值；新增回归测试 |
| A10 | 依赖漏洞（govulncheck 26 可达） | **已完成**（`a980344`）：Go 1.26.11 + grpc v1.83.2 + x/net v0.60.0；默认/全 tag 复扫均 0 可达 |
| A8 | proc 模式未进打包/CI | **已完成**（`38a3fc8`）：`scripts/build.sh` 增加 `ASSCOR-kernel-proc` + `federation-mod`；CI 增加 proc kernel/child 构建与测试 |
| A2 | federation-mod 无自动重启 | **已完成**（`324ae9c`）：Proxy supervisor 每 2s ping，失败后指数退避（1s→60s）重启并重配/重推快照；smoke 实测 kill 后 ~2s 拉起 |

| A4 | 快照间隔=上报周期 | **已完成**（`4c25520`）：`[federation] snapshot_interval_sec` 独立配置 |
| A6 | adapterhub/attck/comms 决策 | **已完成**（`e26cc19`）：ADR-001/002/003，adapterhub 冻结 |
| A19 | resilience.circuit 未解析 | **已完成**（`4a92321`）：阈值/窗口/冷却配置化并启动注入 |
| D-08 | 命令未来时间戳/重放 | **已完成**（`8d46197`）：未来 >1min 拒绝 + 10 分钟重放缓存 |
| D-09 | git 参数/解压炸弹 | **已完成**（`8d46197`）：`git clone --` + 解压 512MiB 上限 |
| D-10 | 多处忽略错误 | **已完成**（`8d46197`）：SPC 读取、trace/session 回退、解压 mkdir |
| D-11 | gRPC/联邦限速 | **已完成**（`95e85f1`）：gRPC 200/s + 流 256；联邦 50/s/IP |
| D2 | GitHub CI 未确认 | **已完成**（`33861f9`）：main `b2f3413` run success |
| D3 | 部署脚本一次性 | **已完成**（`57fa6bd`）：`scripts/deploy-federation.sh` |

## 说明

- 延后项保留在本文档的结案表中，不再作为 open 项；触发条件满足时由维护者重新开项。
- 本文档是清单，不是路线图；路线图另见 `docs/1-current/design/ARCH_DECISIONS_2026-11-27.md` 与各专题审计。
