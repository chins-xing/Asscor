package srddyn

import "testing"

// 三套预设都必须满足 §2 的状态域：s,h ∈ [0,1]；d,c ≥ 0。
func TestPresetsStayInDomain(t *testing.T) {
	sets := map[string]Params{
		"legacy": LegacyParams(),
		"A":      ParamsA(),
		"B":      ParamsB(),
	}
	for name, p := range sets {
		for _, u := range []float64{0, 0.5, 1, 2} {
			x := State{S: 1}
			for k := 0; k < 20000; k++ {
				x = RK4Step(x, u, nil, p, 0.01)
				if x.S < -1e-9 || x.S > 1+1e-9 {
					t.Fatalf("%s u=%.1f: s=%.4f 越出 [0,1]", name, u, x.S)
				}
				if x.H < -1e-9 || x.H > 1+1e-9 {
					t.Fatalf("%s u=%.1f: h=%.4f 越出 [0,1]", name, u, x.H)
				}
				if x.D < -1e-9 || x.C < -1e-9 {
					t.Fatalf("%s u=%.1f: d=%.4f c=%.4f 出现负值", name, u, x.D, x.C)
				}
			}
		}
	}
}

// 校准的目标是把健康支的折叠点往右推：fold(B) > fold(A) > fold(legacy)。
func TestFoldOrdering(t *testing.T) {
	fold := func(p Params) float64 {
		lo, hi := 0.0, 1.0
		for i := 0; i < 14; i++ {
			mid := (lo + hi) / 2
			if steadyS(p, mid) >= 0.5 {
				lo = mid
			} else {
				hi = mid
			}
		}
		return lo
	}
	fl, fa, fb := fold(LegacyParams()), fold(ParamsA()), fold(ParamsB())
	if !(fa > fl) {
		t.Fatalf("A 的折叠点 %.4f 未超过原版 %.4f", fa, fl)
	}
	if !(fb > fa) {
		t.Fatalf("B 的折叠点 %.4f 未超过 A %.4f", fb, fa)
	}
	// 校准下限：A 至少把可用区间放大一个数量级
	if fa < fl*8 {
		t.Fatalf("A 折叠点 %.4f 未达到原版 %.4f 的 8 倍", fa, fl)
	}
}

func steadyS(p Params, u float64) float64 {
	x := State{S: 1}
	for k := 0; k < 60000; k++ {
		x = RK4Step(x, u, nil, p, 0.01)
	}
	return x.S
}
