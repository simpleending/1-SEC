package runtime

import (
	"context"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestExternalFindingIsShownAsAReport(t *testing.T) {
	w, p := New(), core.NewAlertPipeline(zerolog.Nop(), 10)
	if err := w.Start(context.Background(), nil, p, &core.Config{}); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	send := func(severity core.Severity) []*core.Alert {
		e := core.NewSecurityEvent("collector:falco", "external_finding", severity, "")
		e.ObservationOnly = true
		e.Details = map[string]any{"rule": "Read sensitive file", "reported_by": "falco", "vendor_level": "Warning", "command_line": "app --password=hunter2abc"}
		if err := w.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		var out []*core.Alert
		for _, a := range p.GetAlerts(core.SeverityInfo, 10) {
			if a.Type == "external_finding_match" { // start-up notices are separate
				out = append(out, a)
			}
		}
		return out
	}
	if got := send(core.SeverityLow); len(got) != 0 {
		t.Fatalf("routine record raised %d alerts", len(got))
	}
	got := send(core.SeverityHigh)
	if len(got) != 1 || got[0].Severity != core.SeverityHigh || !got[0].ObservationOnly ||
		!strings.Contains(got[0].Description, "Reported by falco, not checked by 1-SEC") || strings.Contains(got[0].Description, "hunter2abc") {
		t.Fatalf("alert: %+v", got)
	}
}
