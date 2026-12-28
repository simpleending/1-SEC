package benignbench

import (
	"crypto/sha256"
	"fmt"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/datapoisoning"
	"github.com/rs/zerolog"
	"testing"
	"time"
)

// Construct the fixture publisher's schedule before dispatch. The handler
// cannot learn approvals from the incoming reports.
func TestUnsignedSchedule(t *testing.T) {
	var r route
	for _, v := range routes {
		if v.module == "data_poisoning" {
			r = v
		}
	}
	rows := map[string]any{}
	const n = 1024
	for i := 0; i < 32; i++ {
		steps := []any{}
		for j := i; j < n; j += 32 {
			key := fmt.Sprintf("sample-%06d", j)
			steps = append(steps, map[string]any{"lineage_id": key, "hash": fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key))), "record_count": 100 + j%12})
		}
		rows[fmt.Sprintf("team-%06d", i)] = map[string]any{"reporter": "offline-example", "source": "weather-station", "tenant_id": "example-lab", "revisions": steps}
	}
	now := time.Now().UTC()
	for _, planned := range []bool{false, true} {
		opts := map[string]any{}
		if planned {
			opts["dataset_revision_plans"] = rows
		}
		g := datapoisoning.New()
		pipe := core.NewAlertPipeline(zerolog.Nop(), 64)
		cfg := &core.Config{Modules: map[string]core.ModuleConfig{r.module: {Enabled: true, Settings: opts}}}
		if err := g.Start(t.Context(), nil, pipe, cfg); err != nil {
			t.Fatal(err)
		}
		critical, notes := 0, 0
		pipe.AddHandler(func(a *core.Alert) {
			switch {
			case a.Type == "data_integrity_violation" && a.Severity == core.SeverityCritical:
				critical++
			case a.Type == "dataset_planned_revision" && a.Severity == core.SeverityInfo && a.ObservationOnly:
				notes++
			default:
				t.Errorf("unexpected %s", a.Type)
			}
		})
		for i := 0; i < n; i++ {
			if err := g.HandleEvent(fixture(r, i, true, now)); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("planned=%t samples=%d critical=%d notices=%d", planned, n, critical, notes)
		if notes+critical != n-32 || planned != (critical == 0) || (!planned && notes != 0) {
			t.Fatal("incorrect change accounting")
		}
		if err := g.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}
