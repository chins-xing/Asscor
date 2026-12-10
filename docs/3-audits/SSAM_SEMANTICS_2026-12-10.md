# SSAM 语义对齐审计（2026-12-10）

> 范围：路线图 `U-03`（公式唯一化）、`U-04`（分数范围）、`U-06`（五类语义分离）。
> 裁定：**D5 — 以代码为准**，即 `ssam-lib/formulas_v2.go` 的 50/30/20 三层加权平均是唯一规范公式；本次只改文档、边界与断言，不改变公式。

## 1. 规范公式（代码为准）

`ssam-lib/formulas_v2.go` 的 `SSAMV20Formula`：

```
layer_intrinsic_coeff = (Σ(S_i·W_i)/ΣW_i) × Π M_j        ∈ [0,1]
layer_exposure_coeff  = clamp(SPC P_score, 0.6, 1.0)     ∈ [0.6,1]
layer_threat_coeff    = clamp(μ, 0.6, 1.0)               ∈ [0.6,1]

final = round(100 × (50·intrinsic + 30·exposure + 20·threat) / 100, 2) ∈ [0,100]
```

- 层权重 **固定 50/30/20**，没有 `[v2_layer_weights]` 配置段；`docs/1-current/whitepapers/项目篇章-系统安全可接受性模型.md` §2.4 原先"管理员可配置层权重"的表述已按代码更正。
- legacy 评分路径（`internal/engine/assessor.go` 的 `computeDynamicFinalScore`）使用同一组权重与同一个下限 0.6，本次补上同样的上限与最终 clamp。

## 2. 本次改动

| 项 | 改动 | 位置 |
|---|---|---|
| U-03 | 白皮书 §2.4 删除"层权重可配置"表述；公式块改写为系数口径（含 `[0.6,1]` 与 `[0,100]`） | `docs/1-current/whitepapers/项目篇章-系统安全可接受性模型.md` |
| U-04 | 两条评分路径把越界系数夹到 `[0,1]`、最终分与置信区间 clamp 到 `[0,100]` | `internal/engine/assessor.go`、`internal/engine/ssam/engine.go` |
| U-06 | 新增语义契约 `ValidateSemantics`（分数/阈值/置信度/概率/决策一致性）；引擎在返回前校验，违规写日志并置 `UncertaintyNote`；白皮书加"五类输出不可互相替代"表 | `internal/model/semantics.go`、`internal/engine/assessor.go` |

## 3. 证据

```
$ go test ./internal/model -run TestValidateSemantics -v
--- PASS: TestValidateSemanticsAcceptsTypicalResult
--- PASS: TestValidateSemanticsFlagsScoreRange
--- PASS: TestValidateSemanticsFlagsProbabilityRange
--- PASS: TestValidateSemanticsFlagsDecisionContradiction
--- PASS: TestValidateSemanticsNil
ok  github.com/chins-xing/asscor/internal/model

$ go test -tags engine ./internal/engine -run 'TestAssessmentSemantics|TestAssessmentScoreIsMonotonic|TestAssessmentClamps' -v
--- PASS: TestAssessmentSemanticsInvariants      # 4 组输入：分数 ∈[0,100]、无违规、决策与阈值一致
--- PASS: TestAssessmentScoreIsMonotonic          # 增加一条失败检查后分数不升
--- PASS: TestAssessmentClampsOutOfRangeRiskCoefficients  # threat=5 时分数仍 ≤100
ok  github.com/chins-xing/asscor/internal/engine
```

## 4. 迁移规则

- 2026-12-10 之前，若 `threat_coefficient` 或 SPC P_score 被配到 >1.0，旧实现不 clamp，可能产生 >100 的 `final_score`；这类历史记录**不可与现行分数直接比较**，需用当前版本重新评估。
- 缺 `final_score` 的历史记录按"未计算"处理，不得补 0。
- 层权重若需调整：改 `ssam-lib` 代码或上游独立仓库（D6 指定权威源），不存在配置开关。

## 5. 残留

- 层权重不可配置（与 D5 一致，不是缺陷）。
- `PrismRiskVelocity` 是有符号变化率，不参与 `[0,1]` 概率校验。
- 现网抽查：2026-12-10 当日 `assessments-20261210.jsonl` + `latest-assessment.json` 共 **1844** 条 `final_score`，越界 **0** 条（脚本按 `final_score < 0 或 > 100` 判定）。
