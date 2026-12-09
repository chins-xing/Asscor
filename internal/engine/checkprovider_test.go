//go:build engine

package engine

import (
	"testing"

	"github.com/chins-xing/asscor/internal/model"
)

// 审查 R-2：内置检查项改为装配期注入后，语义必须与原来的 checks.GetAll()
// 一致——未注入时为空、注入后按注入内容返回、nil 注入不得清空已有实现。
func TestSetCheckProvider(t *testing.T) {
	old := getAllChecks
	defer func() { getAllChecks = old }()

	getAllChecks = func() []model.CheckItem { return nil }
	if got := getAllChecks(); len(got) != 0 {
		t.Fatalf("未注入时应为空，得到 %d 项", len(got))
	}

	SetCheckProvider(func() []model.CheckItem {
		return []model.CheckItem{{ID: "OT-001", Domain: "operation_trust", Name: "n", Delta: 5}}
	})
	got := getAllChecks()
	if len(got) != 1 || got[0].ID != "OT-001" {
		t.Fatalf("注入未生效：%+v", got)
	}

	SetCheckProvider(nil)
	if got := getAllChecks(); len(got) != 1 {
		t.Fatalf("nil 注入不应清空已注入的实现，得到 %d 项", len(got))
	}
}
