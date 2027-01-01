package injection

import (
	"testing"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

func TestInputEvidenceForm(t *testing.T) {
	e := core.NewSecurityEvent("reports", "http_request", core.SeverityInfo, "summary")
	if _, s := selectedFields(e); s != core.InputMissing {
		t.Fatal(s)
	}
	e.Details["form_data"] = "calendar"
	e.Details["body_truncated"] = true
	if f, s := selectedFields(e); s != core.InputTruncated || f["form_data"] != "calendar" {
		t.Fatal("available fields were lost")
	}
}

func TestSummaryThatRepeatsTheAddressGivesNoSecondAlert(t *testing.T) {
	const attack = "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
	for name, c := range map[string]struct {
		path, summary string
		want          int
	}{
		"copy of the address": {attack, "GET " + attack + " → 403", 1},
		"only in the summary": {"/products", "GET " + attack, 1},
		"another attack":      {attack, "GET /?q=<script>alert(document.cookie)</script>", 2},
		"ordinary":            {"/products?id=1", "GET /products?id=1 → 200", 0},
	} {
		alerts := core.NewAlertPipeline(zerolog.Nop(), 10)
		s := startedShieldWithPipeline(t, alerts)
		e := core.NewSecurityEvent("web", "http_request", core.SeverityInfo, c.summary)
		e.SourceIP, e.Details = "93.184.20.9", map[string]any{"method": "GET", "path": c.path}
		_ = s.HandleEvent(e)
		if got := alerts.GetAlerts(core.SeverityInfo, 10); len(got) != c.want {
			t.Errorf("%s: %d alerts, want %d", name, len(got), c.want)
		}
	}
}
