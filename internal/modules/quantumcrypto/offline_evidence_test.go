package quantumcrypto

import (
	"context"
	"math"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestOfflineEvidenceMigrationEvidence(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		total, migrate, ready any
		incomplete, report    bool
		summary               string
	}{
		{"missing", nil, nil, nil, true, false, ""},
		{"ambiguous denominator", nil, 2, 0, true, true, "Coverage is unknown"},
		{"empty", 0, 0, 0, true, false, ""},
		{"unknown remainder", 4, 0, 2, true, false, ""},
		{"overlap", 5, 3, 4, true, true, "Coverage is unknown"},
		{"fractional", 3, 1.5, 1, true, false, ""},
		{"negative", 5, -1, 0, true, false, ""},
		{"outside precision", float64(1 << 53), 0, 0, true, false, ""},
		{"upper bound", math.MaxInt, math.MaxInt, 2, true, true, "Coverage is unknown"},
		{"complete JSON", float64(3), float64(0), float64(3), false, false, ""},
		{"migration", float64(4), float64(1), float64(2), false, true, "25.0%) requiring migration, 2 ready and 1 unclassified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := core.NewAlertPipeline(zerolog.Nop(), 20)
			m := New()
			if err := m.Start(context.Background(), nil, p, &core.Config{}); err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			e := core.NewSecurityEvent("fixture", "crypto_inventory", core.SeverityInfo, "Inventory")
			e.Details = map[string]any{"total_algorithms": tc.total, "vulnerable_count": tc.migrate, "pqc_ready_count": tc.ready}
			if err := m.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			incomplete, report := false, false
			for _, a := range p.GetAlerts(core.SeverityInfo, 20) {
				if !a.ObservationOnly || e.ObservationOnly || a.Metadata["parent_event_id"] != e.ID || tc.incomplete && strings.Contains(a.Description, "%") {
					t.Fatalf("misleading report: %+v", a)
				}
				switch a.Type {
				case "crypto_inventory_incomplete":
					incomplete = true
				case "crypto_inventory_report":
					report = true
					if !strings.Contains(a.Description, tc.summary) {
						t.Fatal(a.Description)
					}
				default:
					t.Fatal(a.Type)
				}
			}
			if incomplete != tc.incomplete || report != tc.report {
				t.Fatalf("incomplete=%v report=%v", incomplete, report)
			}
		})
	}
}
