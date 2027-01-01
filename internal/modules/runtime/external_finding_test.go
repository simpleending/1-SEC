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

// Suricata and Zeek report about a connection, not about a program.
func TestFindingOfANetworkSensorNamesTheConnection(t *testing.T) {
	w, p := New(), core.NewAlertPipeline(zerolog.Nop(), 10)
	if err := w.Start(context.Background(), nil, p, &core.Config{}); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	e := core.NewSecurityEvent("suricata", "external_finding", core.SeverityMedium, "")
	e.SourceIP, e.DestIP, e.ObservationOnly = "203.0.113.9", "10.0.0.9", true
	for key, value := range map[string]string{"reported_by": "suricata", "rule": "ET X", "vendor_level": "1", "connection": "203.0.113.9:1 to 10.0.0.9:80 (TCP)", "category": "Attempted Admin", "action": "blocked"} {
		e.Details[key] = value
	}
	for range 5 {
		_ = w.HandleEvent(e)
	}
	var text []string
	for _, a := range p.GetAlerts(core.SeverityInfo, 10) {
		if a.Type == "external_finding_match" {
			text = append(text, a.Description)
		}
	}
	if len(text) != 1 {
		t.Fatalf("%d alerts", len(text))
	}
	for _, want := range []string{"Reported by suricata", "ET X", "203.0.113.9:1 to 10.0.0.9:80 (TCP)", "Attempted Admin", "The tool blocked it."} {
		if !strings.Contains(text[0], want) {
			t.Errorf("%q is missing in %q", want, text[0])
		}
	}
}
