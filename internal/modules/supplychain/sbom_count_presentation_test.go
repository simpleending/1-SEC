package supplychain

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// These are inert supplied counts: no scanner, registry, reporter, or response engine.
func TestSuppliedSBOMCountPresentation(t *testing.T) {
	const critical = "sbom_critical_vulns"
	const high = "sbom_high_vulns"
	for _, tc := range []struct {
		name, details, kind, counts string
	}{
		{"omitted counts", `{"critical_count":3}`, critical, "critical 3; high unknown; total unknown."},
		{"explicit high zero", `{"critical_count":3,"high_count":0,"vulnerability_count":4}`, critical, "critical 3; high 0; total 4."},
		{"only high supplied", `{"high_count":2}`, high, "critical unknown; high 2; total unknown."},
		{"complete counts", `{"critical_count":3,"high_count":7,"vulnerability_count":25}`, critical, "critical 3; high 7; total 25."},
		{"malformed secondary counts", `{"critical_count":3,"high_count":1.5,"vulnerability_count":"private fixture text"}`, critical, "critical 3; high unknown; total unknown."},
		{"negative secondary count", `{"critical_count":3,"high_count":-1,"vulnerability_count":5}`, critical, "critical 3; high unknown; total 5."},
		{"inconsistent total", `{"critical_count":3,"high_count":0,"vulnerability_count":0}`, critical, "critical 3; high 0; total 0. A severity count exceeds the reported total."},
		{"negative total", `{"high_count":2,"vulnerability_count":-1}`, high, "critical unknown; high 2; total unknown."},
		{"too large to report exactly", `{"high_count":2,"vulnerability_count":9007199254740992}`, high, "critical unknown; high 2; total unknown."},
		{"no qualifying counts", `{"critical_count":0,"high_count":0,"vulnerability_count":15}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newCapPipeline()
			s := startedSentinel(t, cp.pipeline)
			e, err := core.UnmarshalSecurityEvent([]byte(`{"source":"fixture","type":"sbom_scan","details":` + tc.details + `}`))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			cp.mu.Lock()
			defer cp.mu.Unlock()
			if tc.kind == "" {
				if len(cp.alerts) != 0 {
					t.Fatalf("no new alert expected: %d", len(cp.alerts))
				}
				return
			}
			if len(cp.alerts) != 1 {
				t.Fatalf("expected one alert; got %d", len(cp.alerts))
			}
			a := cp.alerts[0]
			severity := core.SeverityHigh
			if tc.kind == critical {
				severity = core.SeverityMedium // nothing says exploited or running
			}
			if a.Type != tc.kind || a.Severity != severity || !strings.HasPrefix(a.Description, "Supplied SBOM counts: "+tc.counts) {
				t.Fatalf("got %q/%v: %q", a.Type, a.Severity, a.Description)
			}
		})
	}
}
