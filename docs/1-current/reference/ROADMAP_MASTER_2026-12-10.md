# ASSCOR 总路线图（2026-12-10）

> **基线**：`ASSCOR-Research-Core` @ `f488b43`、`main` @ `ffeba87`。
> **来源**（三份合并，去重后 60 项；2026-12-10 实验室实测新增 U-61、U-62，共 62 项）：
> 1. [OPEN_ITEMS_2026-11-05.md](../../3-audits/OPEN_ITEMS_2026-11-05.md) —— 项目自己的未完成项清单（ARC 13 条未关闭 / main 6 条）；
> 2. 《ASSCOR 工程审查与整改路线图》（2026-12-09，代码快照审查）—— 已逐条核对过，见 [SRD_DYN_DATASET_VALIDATION_2026-12-10.md](../../3-audits/SRD_DYN_DATASET_VALIDATION_2026-12-10.md) 的口径；
> 3. 《ASSCOR 项目现存问题审查报告》（2026-12-10，本次）—— P0～P2 共 30 余条。
>
> **编号**：`U-xx` 为本路线图统一编号；括号内是原编号（`I-*`/`O-*`/`S-*`/`R-*` 来自 OPEN_ITEMS，`§` 指向审查报告章节）。
> **状态**：`待决策`（需要产品/部署选择）｜`可执行`（我方可直接改并验证）｜`待窗口`（需停机/部署）｜`已否证`（核实为不成立）。

---

## 0. 一句话结论

代码能力已经铺开，**缺的是"可验证"**：数学语义、研究结论、部署闭环三者都还没有形成可复现的证据链。因此路线图的第一原则是 **先证伪、再扩建**——任何"已实现"的宣称都要先能被测试或运行证据支撑。

---

## 1. P0：让核心结论可信（6 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-01 | §3.1 / S-3 | SRD-DYN 时间外预测是否优于基线 | **已实测否证**：LANL 58 天聚合序列上 h=7 输给持久性基线（0.0800 vs 0.0794），h=3 输给静态均值 | 要么补出能赢的场景并给出边界，要么把表述收缩为"动力学解释/仿真" | 待决策 |
| U-02 | §3.2 | Edge Factor 样本量与设计矩阵秩不足，参数不可辨识 | 未处理 | 报告设计矩阵秩、条件数、共线性；不可辨识时输出"证据不足"而非系数 | 可执行（需数据集） |
| U-03 | §4.1 | SSAM 文档公式与代码不一致（文档"三层乘法" vs 代码 50/30/20 加权） | 未处理，**属最高优先**：这是"分数怎么来的"的定义问题 | 选定唯一规范公式，文档与代码统一，加性质测试（单调性/边界/范围） | 可执行 |
| U-04 | §4.2 | SSAM 分数范围不确定（0–100 vs 0–1 vs 可 >100） | 未处理 | 明确输出范围并加断言；历史版本给出迁移规则 | 可执行 |
| U-05 | §4.3 | 置信区间未经校准 | 未处理 | 报告校准曲线 / ECE / 覆盖率；未校准则不给区间 | 可执行 |
| U-06 | §4.4 | 评分指数、风险排序、事件概率、统计置信度、可接受性决策被混用 | 未处理 | 五类语义分开命名并在 API/文档中固定，禁止互相替代 | 可执行 |

## 2. P1：运行时可靠性（6 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-07 | §7.1 | Bus 异步 Publish 满载时静默丢消息（`DroppedCount++` 后跳过） | **已关闭**（2026-12-10）：新增 `DeliveryLevel`（BestEffort 保留丢+计数；Guaranteed 在 ctx 限期内等待容量，**不丢弃**，关闭返回 `ErrBusClosed`，全有或全无地接纳后起 handler）；`agent.registered`/`agent.timeout`（持久化审计写）改为 Guaranteed（5s 上限）；评估结果本就走 `PublishSync`；`GetMetrics` 新增 `QueueDepth`/`InFlight` | 定义交付等级；关键事件走持久化/可重放；暴露队列深度与丢弃数 | **已关闭** |
| U-08 | §7.2 | Bus.Stop 与 Publish 的 WaitGroup 生命周期竞态 | **已关闭**（2026-12-10）：`Publish` 在总线读锁内检查 `closing` 并完成 `wg.Add`，`Stop` 在同一写锁内置 `closing` 后再 `wg.Wait`，Add 不可能与 Wait 并发；新增 100 轮并发 Stop/Publish 压力用例，CI 增加 `-race` 步骤 | `-race` 下并发 Stop/Publish 无 panic/泄漏；加压力测试 | **已关闭** |
| U-09 | §7.3 | Persistence.Stop 不等三个后台循环退出 | **已关闭**（2026-12-10）：Stop 先退订总线、等 flushLoop 退出并 flush/关闭 writers，再等 cleanupLoop/backupLoop（快照+归档写完），带 30s/120s 超时保护。Lab 曾实测 0 字节 shutdown 快照（`snapshot-20261210-040931.jsonl`） | Stop 返回后无后台 goroutine；文件末尾完整 | **已关闭** |
| U-10 | §7.4 | 快照/归档不 flush 缓冲区，且 `m.mu` 非 writer 一致性屏障 | **已关闭**（2026-12-10）：快照/归档开头先 `flushAll()`；每份快照写 `<snapshot>.jsonl.meta.json`（每文件 `first_line`/`last_line`/`bytes`、复制起止时间、总行数），prune 连带删除 meta 并计入容量 | 快照记录起止序号；持续写压力下恢复记录数可核对 | **已关闭** |
| U-11 | 路线图A §3.5 | Append 成功 ≠ 落盘（bufio + 30s flush） | **已关闭**（2026-12-10）：新增 `AppendDurable`（写入后 flush+fsync）；`WriteAssessment`/`WriteAudit` 走该路径，通用 `Append` 保持 30s 缓冲语义并注释说明 | 区分 AppendBuffered/Flush/Sync；关键事件同步路径 | **已关闭** |
| U-12 | 路线图A §3.6 | 快照/归档缺恢复、校验、版本迁移链路 | **已关闭**（2026-12-10）：新增 `cmd/asscor-restore`（按 meta 字节区间拆分快照、逐条 JSON 校验、行数核对；支持 `-out` 恢复 / 仅校验 / `-force`），并完成一次现网演练 | 提供恢复工具 + 一次恢复演练记录 | **已关闭** |

## 3. P1：安全边界（4 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-13 | §8.1 | `Append(dataset)` 无路径约束，可路径穿越 | **已关闭**（2026-12-10）：`validateDatasetName` 白名单 `^[a-z][a-z0-9_-]{0,63}$`，非法名直接返回错误、不建 writer | dataset 白名单 + `filepath.Base/Rel` 边界校验 + 穿越用例 | **已关闭** |
| U-14 | §8.2 | `sandboxed` 策略无沙箱实现，落 whitelist 分支 | 已核对属实（`extension_executor.go:105,108`） | 要么实现 UID/namespace/seccomp/cgroup，要么删除该枚举值 | 待决策 |
| U-15 | §8.2 | `ValidateScript` 与 `ExecuteCustom` 路径校验不一致 | **已关闭**（2026-12-10）：两者共用 `resolveScriptPath`（`filepath.Rel` 包含性校验、拒绝绝对路径、`../` 在 stat 之前就拒绝；`scripts/` 回退只对裸文件名生效） | 统一路径约束并加用例 | **已关闭** |
| U-16 | §8.3 | TLS 验证存在可关闭路径（4 处 `InsecureSkipVerify`） | 已核对属实（`agent.go:399,445,475`、`spc_fetch_misp.go:336`） | 生产默认强制校验；关闭需显式隔离开关；未知 CA/过期/主机名不符有测试 | 可执行 |

## 4. P1：部署闭环（6 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-17 | §6.1 / O-1 | Federation 从未实际运行（无 5099、无 federation-mod） | 已核实 | 多节点可复现部署；节点发现/身份/汇总/退出重入全部有运行证据 | 待决策 |
| U-18 | §6.1 / O-2 | 两条互不相通的评估集群（VM910 vs CT930-932），数据不汇总 | 已核实 | 明确"单机多实例"还是"联邦"，二选一后消除歧义 | 待决策 |
| U-19 | §6.2 / O-4 | 签名器未初始化 + 线上二进制无 I-1 | **已关闭**（2026-12-10，用户授权为纯实验场景临时退出 secure mode）：新内核 `0de3cde2…` 已上线，`/data/latest-assessment.json` 带 64 位十六进制 `signature`，`VerifyDocument`=OK；改写 `final_score` 的副本=`signature mismatch`；上线后不再出现 `dashboard rename` 错误。secure mode 状态与旧二进制均已备份（`/var/lib/asscor/securemode-off-20261210/`、`bin/kernel.bak-20261210-u19`） | 重建部署后 `latest-assessment.json` 带签名且可验；篡改可检出 | **已关闭** |
| U-20 | §6.4 / O-7 | SIEM 出站 `wazuh.internal` 解析失败，每轮评估报错 | 已核实 | 指向真实主机或显式关闭；告警不再刷屏 | 待决策 |
| U-21 | §6.5 / O-8 | 部署路径与文档不一致（`~/asscor/data` 空壳，真实 `/data`） | 已核实（2026-12-10）：systemd `ExecStart --config /home/asc/asscor/etc/kernel.ini`（该明文不存在）；进程 cwd 为 `/`，相对 `data/` 即 `/data`（真实写入）；`/var/lib/asscor/latest-assessment.json` 停在 11-30 | 部署文档写真实路径；新环境按文档可跑通 | 可执行 |
| U-22 | §6.3 / O-6 | Agent 事件持久化"断档" | **已否证**：仅在注册/超时时写，期间无事件属正常 | 无需处理，保留结论 | 已否证 |

## 5. P1：拓扑路径语义（6 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-23 | §5.2.1 | DNAT 转换路径不完整 | 未处理 | 转换前后地址都进入判定并可输出证据 | 可执行 |
| U-24 | §5.2.2 | 路由查询未完全融入端到端可达性 | 未处理 | 路由表参与同一判定流程 | 可执行 |
| U-25 | §5.2.3 | Zone 隔离语义不完整 | 未处理 | Zone 作为显式约束参与判定 | 可执行 |
| U-26 | §5.2.4 | SNAT 与完整 NAT 模型未完成 | 未处理 | 同上 | 可执行 |
| U-27 | §5.2.5 | SRD 反馈尚未形成完整验证 | 未处理 | 拓扑 → 风险评估的联动有端到端用例 | 可执行 |
| U-28 | §5.2.6 | 大规模网络测试不足 | 未处理 | 万级节点性能与正确性报告 | 可执行 |

## 6. P1：上下文与降级（3 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-29 | §9.1 | Context 未贯穿调用链（评估内部自建 `context.Background()`） | **已关闭**（2026-12-10）：新增 `AssessContext` / `AssessFromResultsContext`（旧方法委托 `context.Background()` 保持兼容）；adapter 管道用调用方 ctx（叠加 120s 上限）；检查并发执行按 ctx 取消、跳过剩余项并写 `UncertaintyNote`；`tryPluginScore` 链路沿用同一 ctx | 调用方取消能中断评估；有取消用例 | **已关闭** |
| U-30 | §9.2 | `AssessFromResults` 返回缓存对象指针（可变） | **已关闭**（2026-12-10）：命中与未命中都返回 `cloneAssessmentResult`（Checks/SPCCVEs/ATT&CK 切片、指向结构、map、PrismIR 均独立），缓存对象不再可被调用方改写 | 返回副本或只读视图；调用方修改不污染缓存 | **已关闭** |
| U-31 | §9.3 | comms 启动失败降级为 CLI-only | **已否证**：`main.go:446-451` 是 `os.Exit(1)` | 无需处理 | 已否证 |

## 7. P1/P2：治理与供应链（5 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-32 | §10.1 / M-1 | main 与 ARC 明显分化，118 个「同步自 ARC」是重写副本 | 已裁定：历史不改写；此后一律 `cherry-pick -x`；底座门禁已上线（92 条登记） | 「同步自」提交数不再增长 | 已裁定 |
| U-33 | §10.2 | SSAM/Prism 存在双份源码（仓内 `ssam-lib`/`prism-lib` 与独立仓库） | 未处理 | 指定权威源码，另一份改为依赖或删除 | 待决策 |
| U-34 | §11.1 | CI 覆盖范围有限（仅部分分支/部分 tag） | 已核对（ci.yml 有 vet/build/test，无 race/fuzz/供应链） | main 与 ARC 都有 CI；必需检查可阻断合并 | 可执行 |
| U-35 | §11.2 | 缺 race / fuzz / 漏洞扫描 / SBOM / 制品签名 / 构建来源证明 / 分支保护 / 回滚演练 | 已核对全缺 | 逐项落地并在 CI 里有可见结果 | 可执行（部分需决策） |
| U-36 | §11.3 | 发布与外部采用证据不足 | 未处理 | 至少一次带签名的可追溯发布 | 待决策 |

## 8. P1/P2：SRD-DYN 规范差距（7 项）

| ID | 来源 | 项 | 现状 | 验收标准 | 归属 |
|---|---|---|---|---|---|
| U-37 | §12.1 | 邻居级联未实现规范中的加权邻接结构（当前对邻居取均值） | 已核对（`srddyn.go:59-65`） | 支持 `A_ij` 权重矩阵并有用例 | 可执行 |
| U-38 | §12.2 | 模拟器主要是单节点 | 已核对 | 多节点耦合模拟 + 拓扑驱动 | 可执行 |
| U-39 | §12.3 | EKF 协方差更新为简化形式 | 未核对 | 与规范公式一致或明确降级说明 | 可执行 |
| U-40 | §12.4 | `Filter.Confidence` 不能解释为概率置信度 | 未处理 | 改名为可信度或给出校准 | 可执行 |
| U-41 | §12.5 | 参数恢复仍是原型级估计器 | 未处理 | 用合成数据做参数回收并报偏差 | 可执行 |
| U-42 | §12.6 | `foldPointParam` 的二分折叠点 ≠ 鞍结分岔分析 | 已核对（我 2026-12-10 的实现也是二分） | 用特征值/延拓法判定分岔，或改名 | 可执行 |
| U-43 | §12.7 | Forecast 测试不能证明真实预测优势 | 已核对 + 已用真实数据否证 | 改为时间外留出集评估（U-01） | 可执行 |
| U-44 | S-2 | 时间单位未定义（`1/δ` 是 50 秒还是 50 天） | 已核对 | 给出单位定义与量纲检查 | 待决策 |

## 9. 继承自 OPEN_ITEMS 的其余未关闭项（8 项）

| ID | 原编号 | 项 | 归属 |
|---|---|---|---|
| U-45 | I-3 | `ASSCOR_TPM_KEYS` 未默认开启（需 30 agent 有 TPM） | 待决策 |
| U-46 | I-5 | TPM PolicyAuthorize / 远端参考值分发 | 待决策 |
| U-47 | I-6 | `agent_hash` 上报后不比对 | 可执行（需 agent 升级） |
| U-48 | I-7 | 联邦 HMAC 不证明分数与 facts 一致 | 待决策 |
| U-49 | I-10 | 停机依赖下一次心跳，非即时推送 | 可执行（需协议改动） |
| U-50 | O-3 | systemd unit 指向的明文 config 不存在（仅 `.enc`；2026-12-10 实测 kernel 以 secure mode run 运行，日志提示 `mode unlock --password`；`/etc/asscor/` 不存在） | **已关闭**（明文 `kernel.ini` 已补，只钉 `[global] data_dir=/data`；ExecStart 指向的文件存在；secure mode 临时退出） |
| U-51 | M-2 | main 154 个迁移前旧文档冻结未迁移 | 已裁定（冻结） |
| U-52 | R-4 剩余 | `.gitattributes` Go 行尾 | **已修复**（2026-12-10 选型 A） |

> 注：`U-52` 已关闭，保留在此仅用于说明来源关系；下次更新本表时移除。

## 9.5 2026-12-10 清点新增：做了一半、没接上（8 项）

这一组不是"没做"，而是**做了主体、忘了收尾**，所以最容易在长期停摆后彻底遗忘。

| ID | 项 | 证据 | 影响 | 归属 |
|---|---|---|---|---|
| U-53 | OSCAL 导出**不可达**：`internal/oscal` 有 `ExportOSCAL`/`ExportOSCALFromRecord` 与 8 个测试，但全仓无任何 import，CLI 也没有 `export oscal` 命令 | （修复前）`git grep "internal/oscal" -- *.go` 为空；`internal/oscal/oscal_export.go:124,142` | 文档却写"OSCAL 导入/导出均已实现"——能力存在但用户无法调用 | **已关闭**（加 `asscor export oscal`） |
| U-54 | **CI 从不构建 `securemode`**：`MODULE_TAGS` 20 个 tag 里没有它，kernel 的安全模式构建在 CI 中一次都没编译过 | `.github/workflows/ci.yml:10` 的 MODULE_TAGS | 安全关键路径无持续集成保护，编译损坏要等上线才发现 | **已关闭**（CI 独立步骤） |
| U-55 | **TPM 路径无自动化覆盖**：`tpm_controller_test.go`/`tpm_pcr_linux_test.go` 依赖 `ASSCOR_TPM_PATH`，CI 无 swtpm ⇒ 4 条测试永远跳过 | `t.Skip("ASSCOR_TPM_PATH not set")` ×4 | TPM 能力只有手动验证记录，没有回归防线 | **已关闭**（CI 起 swtpm） |
| U-56 | **启动时空签名调用**：`integrity.GetSigner().Sign(nil)`，注释自承认是占位 | `cmd/kernel/main.go:201` | 每次启动多一次无用调用，且误导读者以为签名在此发生 | **已关闭**（删除空签名链） |
| U-57 | **依赖安装目录未实现**：`targetDir := dep.Repo`，注释写"actual target would be derived" | `optional/pkgmgr/manifest.go:199` | 包管理器的依赖落盘路径是占位值，安装会装到错误位置 | **已关闭**（改为显式未解析） |
| U-58 | **算法基线测试会静默跳过**：`TestVerifyAlgoDetectsMutation` 在默认权重为空时 `t.Skip` | `internal/integrity/algo_mutation_test.go:40` | 若 SSAM 默认权重被清空，这条防线"看起来通过"其实是没跑 | **已关闭**（改为失败） |
| U-59 | **vault fsync 失败路径永不可测**：root 绕过 0444，测试自我跳过 | `internal/securemode/vault_test.go:390` | 落盘失败的处理逻辑没有任何测试覆盖 | **已关闭**（sync 故障注入） |
| U-60 | **验收脚本注释过时**：`federation-verify.sh` 仍指向 `internal/federation/master.go`，实际代码在 `extensions/federation` | `scripts/federation-verify.sh:53,648` | 排查时会找错文件 | **已关闭**（改注释） |

### 9.5.1 关闭记录（2026-12-10）

| ID | 改动 | 证据 |
|---|---|---|
| U-53 | `cmd/asscor` 新增 `export oscal` 子命令（`-input` AssessmentResult / `-record` AssessmentRecord，json+xml）；`ExportOSCALFromRecord` 补回逐条检查与内核安全域；`scripts/build.sh` 与 CI 的 asscor 构建加 `oscal` 标签；手册 §13.2 记录用法 | `go test -tags "engine,checks,adapter,spc,attck_ext,oscal" ./cmd/asscor/` |
| U-54 | CI 新增独立步骤：`go build`/`go test -tags "securemode,$MODULE_TAGS" ./cmd/kernel/`；**不**把 securemode 放进发布 `MODULE_TAGS`（无 TPM 的部署会被 fail-closed 拦下） | 本地同命令通过；`cmd/kernel/securemode_on_test.go` 进入 CI |
| U-56 | 删除 `resilience.SetSignCallback`/`SignCallback`/`signIncident` 与 `cmd/kernel/main.go` 的 `Sign(nil)` 占位链（该链从未真正签名，incidentReport 也没有签名消费方） | `git grep -n "SetSignCallback" -- cmd internal` 为空；`go test -tags resilience ./internal/resilience` |
| U-57 | `dependencies[].repo` 不再记为已解析边：`dependencies` 段没有落盘目标，改为显式 unresolved 并指向 `external_sources`（`resolve`/`install`/`graph` 打印 repo 名并以非零退出） | `go test ./optional/pkgmgr/`（`TestResolveDependenciesRepoDependencyIsUnresolved`） |
| U-58 | `TestVerifyAlgoDetectsMutation` 在 `ssam.DefaultWeights` 为空时改为 `t.Fatal` | `go test -tags integrity ./internal/integrity` |
| U-60 | `federation-verify.sh` 的端点/命令注释改指 `extensions/federation/master.go`、`extensions/federation/command.go` | `git grep -n "internal/federation" -- scripts` 为空 |
| U-55 | CI 新增 `TPM tests (swtpm)` 步骤：apt 安装 swtpm → unix socket → `TestRealTPM*`，PCR 策略用 `ASSCOR_TPM_PCRS=23` 单独跑；实验室内用**同一组命令**对 PVE 的 swtpm 实测 | 4 条全 PASS（含 PCR 策略）；`./securemode.test`（linux/amd64，跨编译）在 PVE 全套绿（53s） |
| U-59 | `syncFile` 改为可注入变量，`TestVaultEncryptFileSyncsPlaintextFirst` 不再依赖 uid/0444（root 下也执行），断言错误含 `sync`、明文未变、无 `.enc` | 同名测试在 Windows 与 PVE Linux 均 PASS |
| 额外（Lab 2026-12-10 发现） | kernel 日志每 ~35 分钟一条 `dashboard rename: ... no such file`：`latest-assessment.json` 用固定 `.tmp` 名，并发写互相踩。改为 `CreateTemp` 唯一临时文件 + `dashboardMu` 串行替换 | `TestWriteDashboardReportConcurrentWriters`（修复前 Windows 稳定失败；修复后 `-count=5` 通过） |
| U-19 | 新内核（`federation,federation_proc,securemode,<MODULE_TAGS>`，sha `0de3cde2…`）上线；按用户授权临时退出 secure mode（状态备份见下），补明文 `kernel.ini` | 现网 `assess` → `signature` 64 位十六进制；`u19verify`=`VERIFY_OK`；改 `final_score` 副本=`VERIFY_FAIL: signature mismatch`；上线后 `dashboard rename` 计数 0 |
| U-50 | `/home/asc/asscor/etc/kernel.ini` 补为 3 行明文（`[global] data_dir=/data`），systemd `ExecStart` 指向的文件真实存在 | 重启后无 `cannot load config`；评估写入仍落 `/data/latest-assessment.json` |
| U-09 | Stop 改为分阶段等待：退订 → 停 flushLoop → flush/close writers → 停 cleanup/backupLoop（等 shutdown 快照与归档写完），超时仅告警 | `TestStopWaitsForBackgroundLoops`（Stop 返回时快照已完整写入）；Lab 重启后 shutdown 快照非 0 字节 |
| U-13 | `Append` 增加 dataset 白名单校验（`assessments`/`audit`/`commands`/`agents`/`cve_cache`/…），非法名在 marshal 与建 writer 之前拒绝 | `TestAppendRejectsTraversalDataset`（`../escape`、`a/b`、绝对路径、NUL、空串全部拒绝，目录内无越界文件） |
| U-15 | `ValidateScript` 与 `ExecuteCustom` 共用 `resolveScriptPath`；穿越路径在 stat 之前拒绝，绝对路径拒绝，`scripts/` 回退只对裸名生效 | `TestValidateScriptRejectsTraversal`（`../outside.sh`、绝对路径、`../run.sh` 全部拒绝；`run.sh`/`scripts/deploy.sh` 仍可解析） |
| U-30 | `AssessFromResults` 命中/未命中都返回独立副本（切片、map、ATT&CK 指针结构、PrismIR 均拷贝） | `TestAssessFromResultsReturnsIndependentCopy`（改写 score/Checks/Extra/WeightShift 不污染后续命中） |
| U-08 | `Publish` 持读锁完成 `closing` 检查与 `wg.Add`，`Stop` 持写锁置 `closing` 后 `wg.Wait`；压测 100 轮 × 4 并发 × 200 次 | `TestPublishConcurrentWithStop`；CI `-race` 步骤（kernel + persistence） |
| U-07 | 总线交付等级：BestEffort 维持丢+计数；Guaranteed 等容量、ctx 超时返回错误、不丢；注册/超时事件改走 Guaranteed；指标暴露 QueueDepth/InFlight。Lab 实测发现「准入 ctx 被调用方 cancel 后 handler 会被跳过」，已改为 ctx 只约束准入（投递用 `context.WithoutCancel`） | `TestPublishGuaranteedWaitsForCapacity`、`TestBusMetricsExposeDepth`、`TestPublishGuaranteedAfterStop`、`TestPublishGuaranteedDeliversAfterAdmissionCancel`（后者的失败即 Lab 现象） |
| U-10 | 快照/归档先 flush；快照旁写 `<snapshot>.jsonl.meta.json`（起止行号/字节/时间窗/总行数）；prune 连带删 meta | `TestSnapshotFlushesBufferAndWritesMeta`（缓冲记录进快照 + meta 行号）、`TestPruneSnapshotsRemovesCompanionMeta` |
| U-11 | `AppendDurable` = Append + flush + fsync；评估结果与审计写改走该路径 | `TestAppendDurableIsVisibleImmediately`、`TestWriteAssessmentIsDurable`（返回即可从文件读到记录） |
| U-29 | 评估入口接受 ctx（`AssessContext`/`AssessFromResultsContext`），adapter 管道与逐检查执行均响应取消，部分结果带 `UncertaintyNote` | `TestAssessContextCancelledAbortsBeforeWork`（取消即返回、0 检查）、`TestAssessFromResultsContextCancelledAbortsBeforeCache`（缓存存在也返回取消结果） |
| U-16 | agent 客户端 TLS 统一 `buildClientTLSConfig`（仅显式 `TLSSkipVerify` 关闭校验）；`diagnoseTLS` 默认校验握手；MISP 仅 `verify_tls=false` 时跳过并 WARN | `TestBuildClientTLSConfigStrictByDefault`、`TestTLSRejectsUnknownAuthority`、`TestTLSRejectsHostnameMismatch`、`TestTLSRejectsExpiredCertificate` |
| U-12 | 新增恢复工具 `cmd/asscor-restore`；`build.sh`/CI 纳入构建与单测 | **恢复演练（2026-12-10，VM910）**：`snapshot-20261210-095338.jsonl`（610,828,503 B，meta 17 文件 / 29,547 行）→ `RESTORE_OK files=17 lines=29547`，落盘 `wc -l` 合计 29,547，全部记录通过 JSON 校验；演练目录已清理 |

> **secure mode 恢复材料**（U-19/U-50 关闭时的临时变更）：`/var/lib/asscor/securemode-off-20261210/` 保存 `.asscor-mode`、`.asscor-pw`、`.asscor-secrets.enc`、`kernel.ini.enc`、`securemode-kernel.tpm`；旧内核在 `bin/kernel.bak-20261210-u19`。恢复需旧 run-mode 密码并 `mode enter --password`（重新绑定新二进制哈希）。

### 9.6 Lab 2026-12-10 新发现（未关闭）

| ID | 项 | 证据 | 影响 | 归属 |
|---|---|---|---|---|
| U-61 | **评估盘被快照填满**：`/data/snapshots` 24 条 × ~550 MB 占满 20 GB 根盘（`pruneSnapshots(dir, 24)` 只按条数、不看容量），盘满后持久化写入失败 | `df -h /` = 100%（103 MB 可用）；`du -x -d2 /data` snapshots 12.8 GB；`internal/persistence/persistence.go` 的 `pruneSnapshots`。2026-12-10 三次备份后删除旧快照（sha `b1c42d5d…` / `954068ad…` / `22bf6f9e…`，宿主机 `build/backup/` 各一份）；新内核 `529e824d…` 已上线（条数 24 + 容量 4 GiB + 512 MiB 告警），目录手工修剪至 3.84 GiB，下一次 hourly tick 起由代码维持 | 保留策略与容量脱钩；盘满时评估落盘静默失败 | **已关闭**（条数 24 + 容量 4 GiB + 512 MiB 低空间告警） |
| U-62 | **两个内核实例互相抢 CLI socket**：`NewCLIModule` 写死 `/opt/asscor/asscor-cli.sock`，`serveCLI` 先 `os.Remove` 再 bind ⇒ 新实例会把正在服务的 socket 摘掉，旧内核 CLI 失联到重启；`ASSCOR_CLI_SOCKET` 因此是死配置 | Lab 2026-12-10 实测（staging 内核启动后现网 CLI `connection refused`）；`internal/cli/module.go:555`、`internal/cli/socket.go:37-43` | 同机第二实例/滚动升级会打断管理面 | **已修复**（`listenSocket` 先探测，拒绝替换活监听；env 生效；3 条 linux 单测） |

## 10. 阶段计划

依赖关系是硬的：**先可靠性 → 再部署 → 再拓扑 → 再研究**。原因是后三者的验收都依赖"数据不丢、能签、能复现"。

### 阶段一：数据可靠性与核心语义（2 周）
`U-07 U-08 U-09 U-10 U-11 U-12 U-13 U-15 U-16 U-29 U-30 U-03 U-04 U-06`
出口条件：`-race` 全绿；路径穿越与 TLS 用例通过；SSAM 公式唯一化并有性质测试；破坏性关闭测试（磁盘满/断电）有记录。

### 阶段二：部署闭环（2 周）
`U-17 U-18 U-19 U-20 U-21 U-22 U-50`
出口条件：多节点可复现部署；签名产物可验；SIEM 无刷屏；文档路径与实际一致。**需要一次部署窗口与 U-17/U-18/U-20 的决策。**

### 阶段三：拓扑路径闭环（3 周）
`U-23 U-24 U-25 U-26 U-27 U-28`
出口条件：端到端路径判定输出完整证据；DNAT/SNAT/Zone/非对称路由测试矩阵全绿；万级节点性能报告。

### 阶段四：研究验证体系（3 周）
`U-01 U-02 U-05 U-37 U-38 U-39 U-40 U-41 U-42 U-43 U-44`
出口条件：严格时间外留出集；参数搜索与测试集隔离；报告基线对比与置信区间；不可辨识时输出"证据不足"。

### 阶段五：发布治理（持续）
`U-32 U-33 U-34 U-35 U-36`
出口条件：CI 覆盖两分支且含 race/fuzz/漏洞扫描；有 SBOM 与制品签名；一次回滚演练。

## 11. 需要你拍板的 8 个决策

| # | 决策 | 影响项 | 我的建议 |
|---|---|---|---|
| D1 | SRD-DYN 定位：继续做预测，还是收缩为动力学解释 | U-01 U-43 | **收缩**——LANL 实测已否证预测优势 |
| D2 | Federation 是产品能力还是实验室能力 | U-17 U-18 | 先定为"实验室"，产品线单机多实例 |
| D3 | SIEM 出站指向真实主机还是关闭 | U-20 | 关闭，避免每轮刷错 |
| D4 | 时间单位（秒/天/事件概率） | U-44 | **天**——与评估节奏一致 |
| D5 | SSAM 公式以哪一版为准 | U-03 U-04 | 以代码 50/30/20 为准，改文档 |
| D6 | SSAM/Prism 权威源码位置 | U-33 | 独立仓库为准，仓内改为依赖 |
| D7 | `sandboxed` 实现还是删除 | U-14 | 删除枚举值（当前是错误安全承诺） |
| D8 | 发布签名与 SBOM 是否纳入门禁 | U-35 U-36 | 纳入，否则供应链证据链断裂 |

## 12. 验收口径（贯穿全路线）

任何一项标记"完成"必须同时满足：

1. **有测试**：失败先于修复存在，且测试断言行为而非实现；
2. **有证据**：命令、输出、环境三者齐全，写进 `docs/3-audits/`；
3. **有回滚**：能指到具体 commit / 二进制 / 配置项；
4. **不夸大**：按审查报告 §15 的能力边界表述，不得把"代码存在"写成"已验证"。

## 13. 与现有系统的关系

- 本路线图**不替代** `OPEN_ITEMS`：后者仍是逐条状态的唯一权威，本文件负责**排序、依赖与阶段**；
- 底座一致性门禁（`scripts/check-main-base-consistency.sh`，92 条登记）继续作为分支治理的机械约束；
- 研究线结论（`SRD_DYN_DATASET_VALIDATION_2026-12-10.md`）是本路线图 U-01/U-02 的证据来源。
