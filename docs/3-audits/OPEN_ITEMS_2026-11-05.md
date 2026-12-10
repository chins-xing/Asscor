# 未完成项总览（2026-11-27 结案）

> **范围说明（2026-11-30）**：本文只统计 2026-11-27 结案时的旧欠账，`open=0` 不代表新路线图完成；LayeredGraph、Secure Mode TPM 等后续工作见各自专题文档；SRD-DYN 仅属于 ARC，main 不含其代码/文档。

> **当前 open 项：4。** 2026-11-27 旧欠账仍为 0（3 项完成、5 项延后、2 项接受/不做），其余 30 项此前已完成/已验证；
> 2026-12-08 分支资产清点 4 项已全部收口：**M-3 已修复**，**M-1、M-2、M-4 已裁定关闭**（见下）。main 不含 I-* 项——TPM 与完整性代码只在 ARC。
> 2026-12-08 架构依赖与文档一致性新增 **R-1～R-4 共 4 项未关闭**。
> 2026-12-09 dl360gen9 现网审计新增 **O-1～O-8 共 8 项未关闭**。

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

## 2026-12-08 分支资产清点（已全部收口）

清点基线：`main` = `6ddcb2f`、ARC = `7bb202a`，分叉点 `df8342e`（2026-09-12）。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| M-1 | 分支治理 | **已裁定（关闭）** | 历史不改写：已推送的 118 个「同步自」重写副本保留（改写会波及另外 55 个已推送提交）。规则：此后 ARC→main 一律 `cherry-pick -x` 并在提交体写来源提交号，禁止再以「重写副本」方式同步；核对 `git log --format=%s ASSCOR-Research-Core..main` 中「同步自」的条数应不再增长 | 流程裁定，无代码改动 |
| M-2 | 分支治理 | **已裁定（冻结）** | 154 个迁移前文档保留在 main：批量删除会丢掉未被 ARC 收编的历史引用，而 `check-doc-refs.sh` 对无人引用的旧文件不报红，删除本身无法验证。规则：main 新增文档只进 `1-current`/`2-experiments`/`3-audits`，旧目录不再增改；迁移触发：下一篇需要修订的旧文档随批迁入并同步删除旧副本 | 两分支 `docs` 目录二级计数 |
| M-3 | 分支治理 | **已修复**（2026-12-08） | 门禁脚本 `scripts/check-main-base-consistency.sh` 与 `scripts/main-base-drift-manifest.txt` 已进 main；登记 89 条（25 条既有 + 38 条 TPM 回滚 + 16 条 SRD-DYN + 8 条完整性修复 + 2 条 SRD-DYN 校准预设）。底座集合同日扩到 `cmd` 全量 + `extensions`——原集合漏掉这两处，联邦快照的 kernel binding 上报漂移此前不可见（扩集合后立刻报出 2 条）。实跑 `=> 黄`（exit 3）：清单外漂移 0、登记失效 0、89 条两侧均与登记一致。同时修掉反向检查把 ARC/main 读反的假红——修复前从 main 工作区跑会报 76 条「登记失效」，现与正向逐条一致 | 正向（ARC 工作区）与反向（main 工作区）两次实跑；`MANIFEST=... bash scripts/check-main-base-consistency.sh` |
| M-4 | 分支治理 | **已裁定（关闭）** | 与 M-3 同一产物：77 条差异（含本条列出的 5 个文件）已全部在 `scripts/main-base-drift-manifest.txt` 登记，逐条写明「ARC-only / 研究接线」理由；是否晋升改为按 manifest 逐条裁定，不再依赖「没有登记表」的口头状态 | 见 M-3 的实跑证据 |

## 2026-12-08 架构依赖与文档一致性（新增）

清点基线：ARC @ `a325693`；`go list` 全 tag 73 包 / 227 条内部 import 边，无环。两条架构项在 main 上同样成立（`main:internal/kernel/locator.go` 同样调 `topology.GetTopology()`）。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| R-1 | 架构 | **已修复**（2026-12-10） | 拓扑类型下沉到 `internal/topology/topotypes`（零依赖），`internal/topology` 保留别名；微内核只 import `topotypes`，子网查询改为装配期注入 `SetTopologyLookup`。`internal/kernel` 已无 `internal/topology` 引用 | 全 tag 构建通过；`TestTopologyLookupInjection`；kernel/topology 测试通过 |
| R-2 | 架构 | **已修复**（2026-12-10） | 内置检查项改为装配期注入，`internal/engine` 直接依赖 6→5。实测传递包数只 208→207 ⇒ 原「编译面偏大」判断不成立（checks 的包与 kernel/adapter 重叠） | `go list -deps -tags engine ./internal/engine` |
| R-3 | 文档 | **已修复**（2026-12-10） | 差距表失据项已在表内标注并补进复核记录：CTI → `internal/cti/cti.go:227` 真实 `http.Client`；Archival → `persistence.go:606` tar+gzip + `backupLoop`；SIEM outbound → `internal/kernel/siem_push.go`；Federation → `extensions/federation` 已落地；L2 SQLite → 规格已变更为 HistoricalStore | `docs/3-audits/WHITEPAPER_GAP_ANALYSIS.md` 复核记录 #3/#4/#7/#10/#11 |
| R-4 | 文档 | **已修复**（2026-12-10） | ①L2 SQLite 作废（规格改为 `HistoricalStore` 且已实现）；②`.gitattributes` 增加 `*.go text eol=lf`（选型 A）。blob 本就是 LF，renormalize 零变化；效果是检出即 LF，tracked `gofmt -l` 从 1825 条假阳性降到 0 | `git ls-files --eol -- "*.go"`；`gofmt -l` 计数 0 |

## 2026-12-09 dl360gen9 现网审计（新增）

审计对象：VM910 `asc-kernel-vm`（192.168.30.50）+ 节点 CT930–932（192.168.30.71–73）+ 30 个 agent CT940–969。现网跑的是 ARC 构建，但这些部署缺陷对任何产线部署同样成立。全部为只读观测。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| O-1 | 部署 | **未修复** | 联邦从未运行：全拓扑 **0 个 `:5099` 监听、0 个 `federation-mod` 进程**；CT930/931/932 各自跑独立 kernel（各监听 `:50051`），不是 master/nodes 联邦形态 | `ss -lntp \| grep 5099`（空） |
| O-2 | 部署 | **未修复** | 两条互不相通的评估集群：VM910 服务 10 个目标，今日 1430 条；CT930–932 服务 30 个 `asc-agt-nk*`。数据各留本机 `/data`，无汇总层 | `/data/assessments-20261209.jsonl` 主机去重 10 |
| O-3 | 部署 | **已修复**（2026-12-10） | systemd `ExecStart` 指向的明文 `kernel.ini` 已补（3 行，仅钉 `[global] data_dir=/data`），重启不再出现 `cannot load config`；Secure Mode 按用户授权为纯实验场景临时退出，状态备份在 `/var/lib/asscor/securemode-off-20261210/` | `ls -l /home/asc/asscor/etc/kernel.ini`；重启日志无 `cannot load config` |
| O-4 | 安全 | **已修复**（2026-12-10） | I-1 已最小移植到 main：`sign.go` 增加 `canonicalJSON`/`SignJSON`/`VerifyJSON`/`VerifyDocument`，`DashboardReport` 增加 `signature` 字段，`WriteDashboardReport` 落盘前签名；测试 `TestSignJSON_RoundTripAndTamper`、`TestWriteDashboardReportSignsAndVerifies`（签名 64 位、`VerifyDocument` OK、篡改副本失败）。TPM 密封密钥（I-3）仍只在 ARC。现网（ARC 构建）已验证：`latest-assessment.json` 签名可验、篡改可检出 | `go test -tags "persistence,integrity" ./internal/persistence`；`go test -tags integrity ./internal/integrity` |
| O-5 | 运维 | **已修复**（2026-12-10） | 改用自带 systemd timer 做 copytruncate 轮转（VM910 无 logrotate、无外网）：`deploy/logrotate/asscor-logrotate.{sh,service,timer}`，阈值 256 MiB、保留 5 份。实测把 327,624,876 字节轮转为 `.1.gz`（18.3 MB），当前文件归零后 kernel 继续写入 | `systemctl list-timers asscor-logrotate.timer`；`ls -la /var/log/asscor-kernel.log*` |
| O-6 | 数据 | **已关闭（误报）** | `agents-*.jsonl` 只在 agent **注册/超时**时写。最后一条 `agent registered` 停在 `2026-12-07T04:37:19Z`，此后无注册也无超时（30 个 agent 一直在线）⇒ 事件流为空属正常，不是丢数据 | `tail -c 60M /var/log/asscor-kernel.log` + `grep "agent registered"`；`grep "agent timeout"` 无输出 |
| O-7 | 运维 | **未修复** | SIEM 出站 `wazuh.internal` DNS 解析失败，每轮评估触发 | 日志 `component=siem` |
| O-8 | 文档 | **未修复** | 数据目录与实际不符：`~/asscor/data` 空壳，真实数据在 `/data`，Secure Mode 状态在 `/var/lib/asscor` | 三处 `ls -la` 对照 |

> 观测基线（非缺陷）：今日 `assessments` 末尾字节 `0x0a`、最后一条完整；60 MB/天。路线图 3.4/3.5 的缓冲丢失风险尚未在现网复现。

## 完成统计

- 已完成 / 已验证：**33 项**
- 接受风险：1 项（B3）
- 关闭（不做）：2 项（B4、B5）
- 延后（带触发条件）：7 项（A1、A3、A5、A7、B1、B2、L-2）
- 分支治理：4 项（M-1～M-4），已修复 1 项（M-3），已裁定 3 项（M-1、M-2、M-4）
- 架构与文档新增：4 项（R-1～R-4），均未修复
- 现网审计新增：8 项（O-1～O-8），均未修复
- 2026-12-10 关闭：R-3（文档失据已回写）、O-6（误报，事件流为空属正常）、O-3（unit 指向的明文 config 已补）、O-4（I-1 最小移植到 main）
- **open：4**（O-1、O-2、O-7、O-8）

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
