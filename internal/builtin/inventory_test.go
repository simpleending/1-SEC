package builtin

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/iot"
	"github.com/1sec-project/1sec/internal/modules/supplychain"
	"github.com/rs/zerolog"
)

func TestInputEvidenceInventory(t *testing.T) {
	for _, tc := range []struct {
		mod                 core.Module
		name, id, kind, key string
		expected            fields
	}{
		{iot.New(), "firmware_expectations", "device_id", "firmware_check", "firmware_version", fields{"vendor": "example", "model": "branch", "release_train": "stable", "firmware_version": "version-1"}},
		{supplychain.New(), "build_expectations", "artifact_name", "build_artifact", "issuer", fields{"issuer": "publisher", "source_revision": "revision", "workflow_id": "workflow", "artifact_digest": "digest"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := core.NewAlertPipeline(zerolog.Nop(), 16)
			settings := fields{tc.name: fields{"first": tc.expected, "second": tc.expected, "third": tc.expected}}
			cfg := &core.Config{Modules: map[string]core.ModuleConfig{tc.mod.Name(): {Enabled: true, Settings: settings}}}
			if err := tc.mod.Start(context.Background(), nil, p, cfg); err != nil {
				t.Fatal(err)
			}
			defer tc.mod.Stop()
			now := time.Now().UTC()
			observe := func(id string, age time.Duration, change bool) {
				e := core.NewSecurityEvent("reports", tc.kind, core.SeverityInfo, "review")
				e.Details = maps.Clone(tc.expected)
				e.Details[tc.id] = id
				e.Details["observed_at"] = now.Add(-age).Format(time.RFC3339Nano)
				e.Details["signature"] = "reference"
				e.Details["provenance"] = "reference"
				e.Details["provenance_policy_result"] = "passed"
				if change {
					e.Details[tc.key] = "sample-difference"
				}
				if err := tc.mod.HandleEvent(e); err != nil || e.ObservationOnly {
					t.Fatal("modified original or failed to handle", err)
				}
			}
			check := func(matches, diff, unknown, stale int) {
				t.Helper()
				s := tc.mod.(core.InputReporter).InputSummary()
				if s.Inventory == nil || *s.Inventory != (core.InventorySummary{Expected: 3, ReportedMatches: matches, Different: diff, Unknown: unknown, Stale: stale}) {
					t.Fatalf("unexpected inventory %+v", s.Inventory)
				}
				data, _ := json.Marshal(s)
				for _, word := range []string{"first", "sample-difference", "workflow", "version-1"} {
					if strings.Contains(string(data), word) {
						t.Fatal("inventory disclosed a value")
					}
				}
			}
			check(0, 0, 3, 0)
			observe("first", time.Hour, false)
			observe("second", 48*time.Hour, false)
			observe("other", time.Minute, false)
			check(1, 0, 2, 1)
			observe("first", 2*time.Hour, true)
			check(1, 0, 2, 1)
			observe("first", time.Minute, true)
			check(0, 1, 2, 1)
			observe("first", time.Minute, false)
			check(0, 0, 3, 1)
			observe("first", time.Second, false)
			check(1, 0, 2, 1)
			notices := p.GetAlerts(core.SeverityInfo, 16)
			if len(notices) != 1 || !notices[0].ObservationOnly || notices[0].Metadata["parent_event_id"] == nil || strings.Contains(notices[0].Description, "sample-difference") {
				t.Fatal("expected a single advisory with parent evidence", len(notices))
			}
		})
	}
}
