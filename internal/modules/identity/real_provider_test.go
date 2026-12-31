package identity

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestAnImportOfAccountsIsToldOnce(t *testing.T) {
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	m := New()
	if err := m.Start(context.Background(), nil, pipeline, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	create := func(ip, by string, n int) {
		for i := range n {
			e := core.NewSecurityEvent("directory", "user_created", core.SeverityInfo, "")
			e.SourceIP = ip
			e.Details = map[string]any{"user_id": fmt.Sprint(ip, by, i), "email": fmt.Sprintf("p%d@example.com", i), "created_by": by}
			if err := m.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	seen := func() (out []core.Severity) {
		for _, a := range pipeline.GetAlerts(core.SeverityInfo, 1000) {
			if a.Title == "Bulk Identity Creation" {
				out = append(out, a.Severity)
			}
		}
		slices.Sort(out)
		return out
	}
	create("203.0.113.9", "", 60)
	if got := seen(); len(got) != 1 || got[0] != core.SeverityHigh {
		t.Fatalf("60 accounts: %v", got)
	}
	create("203.0.113.9", "", 60)
	if got := seen(); len(got) != 2 {
		t.Fatalf("ten times as many: %v", got)
	}
	create("10.0.0.5", "it-admin", 20)
	create("10.0.0.5", "", 1) // nobody is named any more
	if got := seen(); !slices.Equal(got, []core.Severity{core.SeverityLow, core.SeverityHigh, core.SeverityHigh, core.SeverityHigh}) {
		t.Fatalf("office: %v", got)
	}
}

func TestRealmAdminIsAnAdminRole(t *testing.T) {
	if r := NewPrivilegeMonitor().Analyze("a", "", "realm-admin", "", "b"); !r.IsEscalation {
		t.Fatal("not seen")
	}
}
