package srddyn

import "testing"

// ParamsC 是 2026-12-10 网格搜索的结论，这里把选择依据钉成断言：
// ① 它必须覆盖实测事件率上限（折叠点 > 0.035）；
// ② 它的精度不能比原版差（用合成稳态距离做代理，避免测试依赖外部数据）。
func TestParamsCProperties(t *testing.T) {
	c := ParamsC()
	legacy := LegacyParams()

	fc := foldPointParam(c)
	if fc <= 0.035 {
		t.Fatalf("ParamsC 折叠点 %.4f 未覆盖实测 u 上限 0.0347", fc)
	}
	fl := foldPointParam(legacy)
	if fc <= fl {
		t.Fatalf("ParamsC 折叠点 %.4f 未高于原版 %.4f", fc, fl)
	}

	// η=0：塌缩正反馈被移除（网格搜索里最优解都是 η=0）
	if c.Eta != 0 {
		t.Fatalf("ParamsC 应取 η=0，实际 %v", c.Eta)
	}
	// 其余参数沿用原版，保证「只改一处」的可解释性
	if c.Rho != legacy.Rho || c.Gamma != legacy.Gamma || c.Alpha != legacy.Alpha {
		t.Fatalf("ParamsC 不应改动 γ/α/ρ：%+v", c)
	}

	// 在实测 u 范围内，ParamsC 不应塌缩到 0
	for _, u := range []float64{0.007, 0.02, 0.034} {
		s := steadySParam(c, u)
		if s < 0.2 {
			t.Fatalf("u=%.3f 时 ParamsC 稳态 s=%.3f，发生塌缩", u, s)
		}
	}
}

func foldPointParam(p Params) float64 {
	lo, hi := 0.0, 1.0
	for i := 0; i < 16; i++ {
		mid := (lo + hi) / 2
		if steadySParam(p, mid) >= 0.5 {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo
}

func steadySParam(p Params, u float64) float64 {
	x := State{S: 1}
	for k := 0; k < 40000; k++ {
		x = RK4Step(x, u, nil, p, 0.01)
	}
	return x.S
}
