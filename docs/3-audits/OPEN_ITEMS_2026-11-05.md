# 未完成项总览（2026-11-27 结案）

> **范围说明（2026-11-30）**：本文只统计 2026-11-27 结案时的旧欠账，`open=0` 不代表新路线图完成；LayeredGraph、Secure Mode TPM 等后续工作见各自专题文档；SRD-DYN 仅属于 ARC，main 不含其代码/文档。

> **当前 open 项：13。** 其中 2026-11-27 旧欠账仍为 0（3 项完成、5 项延后、2 项接受/不做）。
> 2026-12-07 完整性 10 项：**4 项已修复**（I-1、I-2、I-4、I-8），**6 项延后**（I-3、I-5、I-6、I-7、I-9、I-10）。
> 2026-12-08 分支治理 4 项：**1 项已修复**（M-3），**3 项已裁定关闭**（M-1、M-2、M-4）。
> 2026-12-08 架构依赖与文档一致性新增 **R-1～R-4 共 4 项未关闭**。
> 2026-12-09 dl360gen9 现网审计新增 **O-1～O-8 共 8 项未关闭**。
> 2026-12-10 SRD-DYN 数据集验证新增 **S-1～S-3 共 3 项**。
> 延后项不是“已实现”，触发条件满足时重新开项。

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

## 2026-12-07 完整性审计（2026-12-08 结案）

| ID | 类别 | 处置 | 证据 / 理由 |
|---|---|---|---|
| I-1 | 完整性 | **已修复**（2026-12-08） | `latest-assessment.json` 落盘前签名：`DashboardReport.Signature` + `integrity.SignJSON` / `VerifyDocument`（canonical JSON，成员顺序无关、数字不过 float64）；测试 `TestSignJSON_RoundTripAndTamper` 覆盖篡改、乱序、缺签 |
| I-2 | 完整性 | **已修复**（2026-12-08） | 签名载荷升 `v2` 并纳入 `checksDigest`（逐条 `check_id`/`domain`/`passed`/`delta`/`source`/`detail`/`effective_confidence`）；测试 `TestSigner_CoversCheckDetails` 覆盖改写 detail/passed/delta/checkid/domain 与顺序 |
| I-3 | 密钥 | **延后**（带触发条件） | `ASSCOR_TPM_KEYS=1` 已可用但未默认；触发：30 个 agent 具备硬件 TPM 或可用 `ASSCOR_TPM_PATH`（当前容器无 TPM，默认启用会 fail-closed 停报） |
| I-4 | 算法 | **已修复**（2026-12-08） | 违规从「只记日志」改为粘性状态：`SetAlgoViolation` → `Sign`/`SignJSON` 拒签，结果不可验而非「带签名但被篡改」；测试 `TestAlgoViolationSuppressesSignature` |
| I-5 | TPM | **延后**（带触发条件） | 已有 PCR/AK/quote/policy/registry/verifier；PolicyAuthorize 签名 PCR 策略与远端参考值分发/吊销传播属新设计项；触发：接入外部参考值源 |
| I-6 | Agent | **延后**（带触发条件） | `agent_hash` 仍未保存/比对；触发：agent 协议增 hash 字段与阈值（需与 30 个 agent 的升级同批） |
| I-7 | 联邦 | **延后**（带触发条件） | 联邦 HMAC 只证明发送者，不证明 `avg_ssam` 与 host facts 一致；触发：引入联邦侧分数重算或跨节点见证 |
| I-8 | 扩展 | **已修复**（2026-12-08） | `VerifyIntegrity` 与执行前校验对 http(s) 空 checksum fail-closed（此前空 checksum 直接跳过）；测试 `TestVerifyIntegrityRejectsUnchecksummedRemoteSource` |
| I-9 | 日志 | **已修复**（2026-12-10，默认关闭） | 每行追加 `_chain_prev`/`_chain_hash`（`sha256(prev + canonical_json)`），`VerifyChain` 能检出改写中间行、删除中间行；进程重启靠 `tailChainHash` 从文件尾接续。默认关闭（`ASSCOR_JSONL_CHAIN=1` 打开）：字段是新增的，改默认会让历史文件首行 prev 对不上 |
| I-10 | 停机 | **延后**（带触发条件） | 停机仍依赖下一次心跳；触发：增加 kernel→agent 的 push 通道 |

## 2026-12-08 分支资产清点（已全部收口）

清点基线：`main` = `6ddcb2f`、ARC = `7bb202a`，分叉点 `df8342e`（2026-09-12）。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| M-1 | 分支治理 | **已裁定（关闭）** | 历史不改写：已推送的 118 个「同步自」重写副本保留（改写会波及另外 55 个已推送提交）。规则：此后 ARC→main 一律 `cherry-pick -x` 并在提交体写来源提交号，禁止再以「重写副本」方式同步；核对 `git log --format=%s ASSCOR-Research-Core..main` 中「同步自」的条数应不再增长 | 流程裁定，无代码改动 |
| M-2 | 分支治理 | **已裁定（冻结）** | 154 个迁移前文档保留在 main：批量删除会丢掉未被 ARC 收编的历史引用，而 `check-doc-refs.sh` 对无人引用的旧文件不报红，删除本身无法验证。规则：main 新增文档只进 `1-current`/`2-experiments`/`3-audits`，旧目录不再增改；迁移触发：下一篇需要修订的旧文档随批迁入并同步删除旧副本 | 两分支 `docs` 目录二级计数 |
| M-3 | 分支治理 | **已修复**（2026-12-08） | 门禁脚本 `scripts/check-main-base-consistency.sh` 与 `scripts/main-base-drift-manifest.txt` 已进 main；登记 89 条（25 条既有 + 38 条 TPM 回滚 + 16 条 SRD-DYN + 8 条完整性修复 + 2 条 SRD-DYN 校准预设）。底座集合同日扩到 `cmd` 全量 + `extensions`——原集合漏掉这两处，联邦快照的 kernel binding 上报漂移此前不可见（扩集合后立刻报出 2 条）。实跑 `=> 黄`（exit 3）：清单外漂移 0、登记失效 0、89 条两侧均与登记一致。同时修掉反向检查把 ARC/main 读反的假红——修复前从 main 工作区跑会报 76 条「登记失效」，现与正向逐条一致 | 正向（ARC 工作区）与反向（main 工作区）两次实跑；`MANIFEST=... bash scripts/check-main-base-consistency.sh` |
| M-4 | 分支治理 | **已裁定（关闭）** | 与 M-3 同一产物：77 条差异（含本条列出的 5 个文件）已全部在 `scripts/main-base-drift-manifest.txt` 登记，逐条写明「ARC-only / 研究接线」理由；是否晋升改为按 manifest 逐条裁定，不再依赖「没有登记表」的口头状态 | 见 M-3 的实跑证据 |

## 2026-12-08 架构依赖与文档一致性（新增）

清点基线：ARC @ `a325693`；`go list` 全 tag 73 包 / 227 条内部 import 边，无环。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| R-1 | 架构 | **已修复**（2026-12-10） | 拓扑数据类型下沉到零依赖的 `internal/topology/topotypes`（`TopoNode`/`TopoLink`/`TopoPolicyRule`/`TopoEdge`/`TopoEvent`/`TopoEventType`），`internal/topology` 保留别名故既有引用零改动；微内核只 import `topotypes`，子网查询改为装配期注入 `SetTopologyLookup`（`cmd/kernel` 注入 `topology.GetTopology`）。`git grep '"internal/topology"' -- internal/kernel/` 现在为空 | 全 tag 构建通过；`TestTopologyLookupInjection` 覆盖未注入/nil 注入/正常注入；kernel+topology+engine+comms 测试通过 |
| R-2 | 架构 | **已修复**（2026-12-10，前提被实测修正） | 内置检查项改为装配期注入（`engine.SetCheckProvider(checks.GetAll)`），`internal/engine` 的直接内部依赖 **6→5**（去掉 `checks`），行为不变且有 `TestSetCheckProvider` 覆盖。**但原判断「编译面偏大」被实测否定**：传递包数只从 **208 → 207**——checks 的 113 个包与 kernel/adapter 已引入的几乎完全重叠。真正的耦合是直接依赖而非传递依赖；`kernel` 仍以类型别名形式被依赖（契约单一来源，属有意设计） | `go list -deps -tags engine ./internal/engine`（207）；全量重编译 5.4s |
| R-3 | 文档 | **已修复**（2026-12-10） | 差距表 5 条失据项已在表内标注并补进「复核记录」：CTI stub → `internal/cti/cti.go:227` 真实 `http.Client`；Archival → `persistence.go:606` tar+gzip + `backupLoop`；SIEM outbound → `internal/kernel/siem_push.go`；Federation → `extensions/federation` 已落地；L2 SQLite → **规格已变更为 HistoricalStore**，不再要求 SQLite | `docs/3-audits/WHITEPAPER_GAP_ANALYSIS.md` 复核记录 #3/#4/#7/#10/#11 |
| R-4 | 文档 | **已修复**（2026-12-10） | ①L2 SQLite 一条**作废**：白皮书已把 L2 规格改成 `HistoricalStore`，`internal/historicalstore` 已实现并被 persistence 引用；②`.gitattributes` 按选型 A 增加 `*.go text eol=lf`。仓库内 blob 本来就是 LF（`git ls-files --eol` 660/660 为 i/lf），renormalize 后暂存区零变化；效果是检出即 LF——本机 `gofmt -l` 从 **1825** 条假阳性降到 **0**（并顺带暴露并修掉 2 处真实格式问题） | `git ls-files --eol -- "*.go"`（w/crlf 0）；tracked `gofmt -l` 计数 0 |

## 2026-12-09 dl360gen9 现网审计（新增）

审计对象：VM910 `asc-kernel-vm`（192.168.30.50）+ 节点 CT930–932（192.168.30.71–73）+ 30 个 agent CT940–969。全部为只读观测。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| O-1 | 部署 | **未修复** | 联邦从未运行：全拓扑 **0 个 `:5099` 监听、0 个 `federation-mod` 进程**；CT930/931/932 各自跑独立 kernel（各监听 `:50051`，`/opt/asscor/bin/kernel`，pid 122），不是交接文档描述的 master/nodes 联邦形态 | `ss -lntp \| grep 5099`（空）；`pct exec 930 -- ps aux \| grep bin/kernel` |
| O-2 | 部署 | **未修复** | 两条互不相通的评估集群：VM910 服务 10 个目标（domA/B/C、ct2、ct3、pivot-1、shadow-2、asc-agent-ct），今日 1430 条；CT930–932 服务 30 个 `asc-agt-nk*`。数据各留本机 `/data`，无汇总层 | `/data/assessments-20261209.jsonl` 主机去重 10；CT940 `--kernel 192.168.30.71:50051` |
| O-3 | 部署 | **未修复** | systemd `ExecStart` 指向 `/home/asc/asscor/etc/kernel.ini`，该明文**不存在**（仅 `kernel.ini.enc`，root 0600）。Secure Mode run 模式生效，但 unit 与实际盘面不一致，重启依赖解密链路 | `systemctl cat asscor-kernel.service`；`ls ~/asscor/etc` |
| O-4 | 安全 | **未修复（待部署窗口）** | 已定位到两层原因：①当前 run（2026-12-07T04:35:18Z 启动）启动行写着 `integrity_sign=true`，但整份日志**没有 "assessment result signing enabled"**——签名器从未初始化（评估结果签名路径未被调用，或 `assessor` tag 未编入）；②`latest-assessment.json` 的签名字段来自 I-1（`DashboardReport.Signature`），那是 ARC 2026-12-08 才加的，**线上二进制是 12-03 构建**，天然没有该字段。修复需重建并重启 kernel（会中断 30 个 agent 的上报），需部署窗口 | `gzip -dc /var/log/asscor-kernel.log.1.gz \| grep "kernel starting"`（12-07 行）；`grep -c '"signature"' /data/latest-assessment.json` = 0 |
| O-5 | 运维 | **已修复**（2026-12-10） | VM910 无 logrotate 且无外网，改用自带 systemd timer 做 copytruncate 轮转：`deploy/logrotate/asscor-logrotate.{sh,service,timer}`，阈值 256 MiB、保留 5 份。实测已把 327,624,876 字节的日志轮转为 `.1.gz`（18.3 MB，约 18× 压缩），当前文件归零后 kernel 继续正常写入（30 秒内 0→5,816 字节，尾部有心跳/审计行） | `systemctl list-timers asscor-logrotate.timer`；`ls -la /var/log/asscor-kernel.log*` |
| O-6 | 数据 | **未修复** | `/data/agents-*.jsonl` 自 `20261207` 后断档，但心跳仍在处理（`12:00:40 ct3 heartbeat received`）。注册/超时事件不再落盘，仅 assessments 在写 | `ls -lt /data/agents-*.jsonl`；日志 heartbeat 行 |
| O-7 | 运维 | **未修复** | SIEM 出站持续失败：`lookup wazuh.internal on 8.8.8.8:53: no such host`，每轮评估触发一次 | 日志 `component=siem` |
| O-8 | 文档 | **未修复** | 交接文档的数据目录与实际不符：`~/asscor/data` 仅有 `source_manager/`（空壳），真实数据在 `/data`，Secure Mode 状态在 `/var/lib/asscor`。按交接排查会找错路径 | 三处 `ls -la` 对照 |

> 观测基线（非缺陷）：今日 `assessments` 文件末尾字节为 `0x0a`、最后一条完整；60 MB/天、10 主机 × 286 条。路线图 3.4/3.5 的缓冲丢失风险**尚未在现网复现**。

## 2026-12-10 SRD-DYN 数据集验证（新增）

依据 [SRD_DYN_DATASET_VALIDATION_2026-12-10.md](SRD_DYN_DATASET_VALIDATION_2026-12-10.md)：LANL cyber1 全量（auth 1.05e9 条 / dns 4.1e7 / flows 1.3e8 / redteam 749）。

| ID | 类别 | 状态 | 摘要 | 证据 |
|---|---|---|---|---|
| S-1 | SRD-DYN | **已裁定**（2026-12-10） | 400 组网格搜索（γ×δ×η×ρ）后选定 **`ParamsC`：δ 0.02→0.5、η 0.2→0**。它在同等精度（RMSE 均值 0.1434，与原版相同）下把折叠点从 0.0072 抬到 **0.0403**，首次覆盖实测 u 上限 0.0347。A（0.1485）与 B（0.1712）精度更差；搜索空间内没有任何一组能超过原版精度 ⇒ 参数不是瓶颈，观测代理才是。`DefaultParams` 保持原值，C 作为数据选定预设并列 | 验证报告 §4.6；`internal/srddyn/params.go` 的 `ParamsC()`；`TestParamsCProperties` |
| S-2 | SRD-DYN | **未修复** | 时间单位仍未定义：`1/δ=50`（原版）与 1（A）意味着"债务半衰期"分别对应 50 秒或 2 天，两者都与"失败历史"的量纲不符；§6.2「统一 Δt、显式时间常数」未落实 | 验证报告 §6 |
| S-3 | SRD-DYN | **研究结论（需决策）** | 按 §8.3 预先写明的判据，动力学模型在时间外预测上**打不过持久性基线**：h=7 持久性 RMSE 0.0794（A 段）/0.0869（全段），最好的动力学为 0.0800/0.0923；h=3 静态均值最优。动力学仅在 h=1 有约 1% 优势 | 验证报告 §4；`build/lanl/compare2.exe` |

> 已可关闭的旧疑问：**7.2 状态域不变性通过**（早前"FAIL"是用 `[0,1]` 误判 d/c 造成的假阳性，已撤回）；**7.4 多稳态/滞回被否证**（40 个初值只收敛到 1 个吸引子，折叠点 u*≈0.0055）；**7.3 级联方向否证**（同边对照 0.291 vs 0.336，0.87x，无提升；全局基线的 1.49x 是主机活跃度混杂）。

## 完成统计

- 已完成 / 已验证：**33 项**
- 接受风险：1 项（B3）
- 关闭（不做）：2 项（B4、B5）
- 延后（带触发条件）：7 项（A1、A3、A5、A7、B1、B2、L-2）
- 完整性：10 项（I-1～I-10），已修复 4 项（I-1、I-2、I-4、I-8），延后 6 项
- 分支治理：4 项（M-1～M-4），已修复 1 项（M-3），已裁定 3 项（M-1、M-2、M-4）
- 架构与文档新增：4 项（R-1～R-4），均未修复
- 现网审计新增：8 项（O-1～O-8），均未修复
- SRD-DYN 验证新增：3 项（S-1～S-3）
- 2026-12-10 关闭：R-3（文档失据已回写）、O-6（误报，事件流为空属正常）
- **open：13**（I-3/I-5/I-6/I-7/I-10 延后 + O-1～O-4、O-7、O-8 + S-2、S-3）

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

- **2026-12-10 清点**：另发现 8 条「主体做了、收尾没接上」的项（OSCAL 导出不可达、CI 不构建 securemode、TPM 测试永远跳过、启动时空签名调用、依赖安装目录占位、算法基线测试会静默跳过、vault fsync 路径不可测、验收脚本注释过时）。为避免同一事实维护两份，这 8 条**只登记在总路线图** [ROADMAP_MASTER_2026-12-10.md](../1-current/reference/ROADMAP_MASTER_2026-12-10.md) 的 `U-53`～`U-60`，本文档不重复列出。
- **2026-12-10 关闭 8/8**：`U-53`（`asscor export oscal` 接上 CLI）、`U-54`（CI 独立步骤构建+测试 securemode）、`U-55`（CI 起 swtpm 跑 4 条 TPM 测试，实验室同命令实测）、`U-56`（删除空签名链）、`U-57`（依赖目标目录占位改为显式未解析）、`U-58`（算法基线测试改为失败）、`U-59`（vault fsync 改为故障注入，root 下也执行）、`U-60`（验收脚本路径注释）。逐条证据见路线图 §9.5.1。
- **2026-12-10 Lab 实测新增**：`U-61` 评估盘被 24 条 ×~550 MB 快照填满（20 GB 盘 100%），盘满后持久化写入失败；保留策略只按条数不按容量。见路线图 §9.6。
- **2026-12-10 Lab 实测新增并修复**：`U-62` 同机第二个内核实例会摘掉现网 CLI socket（`ASSCOR_CLI_SOCKET` 是死配置）；已改为探测后拒绝替换活监听。见路线图 §9.6。
- **2026-12-10 关闭部署项**：`U-19`（新内核上线、`latest-assessment.json` 带签名且篡改可检出）、`U-50`（systemd 指向的明文 `kernel.ini` 已补）。secure mode 按用户授权为纯实验场景临时退出，状态与旧二进制均已备份（见路线图 §9.5.1 的恢复材料）。
- **2026-12-10 关闭 `U-61`**：快照保留改为「条数 24 + 容量 4 GiB」双上限并加 512 MiB 低空间告警；`TestPruneSnapshotsBySize` 覆盖「条数未超但容量超」的场景。
- **2026-12-10 关闭 `U-09`/`U-13`**：Stop 分阶段等待三个后台循环（含 shutdown 快照/归档），杜绝 0 字节快照；`Append(dataset)` 加白名单，拒绝路径穿越。
- **2026-12-10 关闭 `U-15`/`U-30`**：脚本路径校验统一（`resolveScriptPath`，穿越在 stat 前拒绝）；`AssessFromResults` 命中与未命中都返回独立副本，调用方修改不再污染缓存。
- **2026-12-10 关闭 `U-08`**：Bus 的 `Publish`/`Stop` 用同一把锁保护 `closing` 与 `wg.Add`，消除 Add/Wait 竞态；新增并发压力用例，CI 增加 kernel+persistence 的 `-race` 步骤。
- **2026-12-10 关闭 `U-07`**：总线新增 BestEffort/Guaranteed 交付等级（Guaranteed 等容量、不静默丢），注册/超时持久化事件改走 Guaranteed；`GetMetrics` 暴露队列深度与在飞 handler 数。
- **2026-12-10 关闭 `U-10`/`U-11`**：快照/归档前先 flush，快照附带 `meta.json`（每文件起止行号、字节、时间窗）；`AppendDurable` 让评估结果与审计写入返回即落盘。
- **2026-12-10 关闭 `U-29`**：评估入口改为接受调用方 ctx（`AssessContext`/`AssessFromResultsContext`），adapter 管道与逐检查执行响应取消，部分结果写入 `UncertaintyNote`；旧签名保持兼容。
- **2026-12-10 关闭 `U-16`**：agent 客户端 TLS 由单一构造函数决定校验（仅显式 `TLSSkipVerify` 才关闭），诊断握手默认校验；MISP 仅在 `verify_tls=false` 时跳过并告警；补未知 CA/过期/主机名不符用例。
- **2026-12-10 关闭 `U-12`**：新增 `cmd/asscor-restore`（按快照 meta 拆分 + JSON/行数校验 + `-force`），并在 VM910 完成恢复演练（17 文件 / 29,547 行全部核对通过）。

- 延后项保留在本文档的结案表中，不再作为 open 项；触发条件满足时由维护者重新开项。
- 本文档是清单，不是路线图；路线图另见 `docs/1-current/design/ARCH_DECISIONS_2026-11-27.md` 与各专题审计。
