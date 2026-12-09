package srddyn

// 参数预设：原版（v0.0.1 参考值）与两套校准目标。
//
// 背景：2026-12-09 的数值审查发现，DefaultParams 下健康支在
// u ≈ 0.0055 处折叠（s* 从 0.80 直接掉到 0），而 u 是"失败/攻击事件
// 强度率"，真实输入远大于该量级 ⇒ 模型在真实数据上没有健康工作点。
//
// DefaultParams 保持原值不变：它是已发布行为的基线，改动会静默改变
// 所有调用方。两套校准作为可选预设并列存在，便于同一套指标下对比，
// 待选定后再决定是否切换默认值。

// LegacyParams 返回 v0.0.1 参考值，与 DefaultParams 完全一致。
func LegacyParams() Params { return DefaultParams() }

// ParamsA 只重标"事件 → 债务 → 压制"这条链路：
//
//	Gamma 0.5 → 0.05（降低单次事件对态势的即时冲击）
//	Delta 0.02 → 0.5（债务半衰期从 ~35 个时间单位降到 ~1.4）
//
// 方程结构不变，仍然是原来的四维漂移。
func ParamsA() Params {
	p := DefaultParams()
	p.Gamma = 0.05
	p.Delta = 0.5
	return p
}

// ParamsB 在 A 的基础上进一步软化塌缩并加快恢复：
//
//	Eta 0.2 → 0.05（塌缩正反馈 η·h·d 减弱）
//	Rho 0.05 → 0.15（自愈速率提高三倍）
//
// 目标是把折叠点推到 u ≈ 0.5 量级，同时缩短撤压后的恢复时间。
func ParamsB() Params {
	p := ParamsA()
	p.Eta = 0.05
	p.Rho = 0.15
	return p
}
