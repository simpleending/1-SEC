package benignbench

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/datapoisoning"
	"github.com/rs/zerolog"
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
	for i := range repeatActors {
		steps := []any{}
		for j := i; j < n; j += repeatActors {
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
		events := make([]*core.SecurityEvent, n)
		for i := range events {
			events[i] = fixture(r, i, true, now)
		}
		l, err := newCaseLedger(r.module, events)
		if err != nil {
			t.Fatal(err)
		}
		pipe.AddHandler(l.receive)
		before := g.InputSummary()
		for i, e := range events {
			if err := g.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			after := g.InputSummary()
			if !oneReceipt(before, after) {
				t.Fatalf("expected one complete receipt for dataset input %d", i)
			}
			before = after
		}
		if err := g.Stop(); err != nil {
			t.Fatal(err)
		}
		var got outcome
		if err := l.finish(&got); err != nil {
			t.Fatal(err)
		}
		critical, notes := got.Types["CRITICAL/data_integrity_violation"], got.Types["INFO/dataset_planned_revision"]
		t.Logf("planned=%t samples=%d critical=%d notices=%d", planned, n, critical, notes)
		if notes+critical != n-repeatActors || len(got.Types) != 1 || planned != (critical == 0) {
			t.Fatal("incorrect change accounting")
		}
		for i, c := range got.RecordStates {
			want := '.'
			if i >= repeatActors {
				want = 'F'
				if planned {
					want = 'I'
				}
			}
			if c != want {
				t.Fatalf("planned=%t input %d got %c, want %c", planned, i, c, want)
			}
		}
	}
}
