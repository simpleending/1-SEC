package datapoisoning

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
	"gopkg.in/yaml.v3"
)

func samplePlan() (*core.Config, map[string]any) {
	steps := []any{}
	for _, s := range []string{"one", "two", "three"} {
		steps = append(steps, map[string]any{"lineage_id": "weather-history", "hash": "sha256:" + contentHash(s), "record_count": 128})
	}
	row := map[string]any{"source": "publisher", "reporter": "publisher", "tenant_id": "team", "revisions": steps}
	settings := map[string]any{planSetting: map[string]any{"reviews": row}}
	return &core.Config{Modules: map[string]core.ModuleConfig{ModuleName: {Enabled: true, Settings: settings}}}, row
}
func plannedReport(s string) *core.SecurityEvent {
	e := revisionEvent(s)
	e.Details["tenant_id"] = "team"
	return e
}
func TestLocalRevisionConfig(t *testing.T) {
	c, _ := samplePlan()
	b, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var cfg core.Config
	if err = yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(core.RedactConfig(&cfg))
	if err != nil || strings.Contains(string(out), planSetting) || strings.Contains(string(out), contentHash("one")) {
		t.Fatal("private plan was disclosed")
	}
	if p, err := readPlans(&cfg); err != nil || len(p) != 1 {
		t.Fatal("invalid round trip", err)
	}
	for _, k := range []string{"duplicate", "typo", "hash", "count", "empty", "reporter", "dataset_lineage", "dataset_expectations"} {
		c, m := samplePlan()
		steps := m["revisions"].([]any)
		switch k {
		case "duplicate":
			steps[1] = steps[0]
		case "typo":
			m["extra"] = true
		case "hash":
			steps[1].(map[string]any)["hash"] = "no"
		case "count":
			steps[1].(map[string]any)["record_count"] = -1
		case "empty":
			m["revisions"] = []any{}
		case "reporter":
			m["reporter"] = "external"
		default:
			c.Modules[ModuleName].Settings[k] = map[string]any{}
		}
		if _, err := readPlans(c); err != errPlan {
			t.Errorf("%s accepted", k)
		}
	}
}
func TestLocalRevisionBoundary(t *testing.T) {
	for _, k := range []string{"sequence", "repeat", "skip", "replay", "wrong start", "wrong hash", "extra", "wrong count", "wrong source", "reporter", "tenant", "lineage", "host", "expected", "mismatch", "not observation", "missing", "stale", "broken", "untrusted", "large"} {
		t.Run(k, func(t *testing.T) {
			c, _ := samplePlan()
			if k == "untrusted" {
				c.Modules[ModuleName].Settings["trusted_data_sources"] = []any{"elsewhere"}
			}
			p := core.NewAlertPipeline(zerolog.Nop(), 20)
			g := New()
			if err := g.Start(t.Context(), nil, p, c); err != nil {
				t.Fatal(err)
			}
			defer g.Stop()
			send := func(e *core.SecurityEvent) {
				if err := g.HandleEvent(e); err != nil {
					t.Fatal(err)
				}
			}
			if k != "wrong start" {
				send(plannedReport("one"))
			}
			e := plannedReport("two")
			switch k {
			case "repeat":
				send(plannedReport("one"))
			case "skip":
				e = plannedReport("three")
			case "replay":
				send(plannedReport("two"))
				e = plannedReport("one")
			case "wrong hash":
				e.Details["hash"] = contentHash("different")
			case "extra":
				send(plannedReport("two"))
				send(plannedReport("three"))
				e = plannedReport("four")
			case "wrong count":
				e.Details["record_count"] = 129
			case "wrong source":
				e.Details["source"] = "other"
			case "reporter":
				e.Source = "other"
			case "tenant":
				e.Details["tenant_id"] = "other"
			case "lineage":
				e.Details["lineage_id"] = "other"
			case "host":
				e.Details["host_id"] = "other"
			case "expected":
				e.Details["expected_hash"] = e.Details["hash"]
			case "mismatch":
				e.Details["expected_hash"] = contentHash("different")
			case "not observation":
				e.ObservationOnly = false
			case "missing":
				delete(e.Details, "record_count")
			case "stale":
				e.Details["observed_at"] = time.Now().Add(-48 * time.Hour).Format(time.RFC3339)
			case "broken":
				gap := plannedReport("one")
				delete(gap.Details, "hash")
				send(gap)
			case "large":
				e.Details["change_percent"] = 50.0
			}
			p.ClearAlerts()
			send(e)
			var notice, warn, large bool
			for _, a := range p.GetAlerts(core.SeverityInfo, 20) {
				notice = notice || (a.Type == "dataset_planned_revision" && a.Severity == core.SeverityInfo && a.ObservationOnly)
				warn = warn || (a.Type == "data_integrity_violation" && a.Severity >= core.SeverityHigh)
				large = large || a.Type == "anomalous_data_change"
			}
			good := k == "sequence" || k == "repeat" || k == "large"
			if notice != good || warn == good || (k == "large" && !large) {
				t.Errorf("notice %t warning %t large %t", notice, warn, large)
			}
		})
	}
}
func TestReportedDigestContinuity(t *testing.T) {
	d := NewDataIntegrityTracker()
	send := func(hash string) bool { return d.RecordUpdate("a", "b", hash, 1, 0).IntegrityViolation }
	if send(contentHash("one")) || send("SHA256:"+strings.ToUpper(contentHash("one"))) || send("") || !send(contentHash("two")) || !send("odd") || !send("other") {
		t.Fatal("digest continuity")
	}
}
