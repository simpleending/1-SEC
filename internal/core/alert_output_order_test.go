package core

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// openIncidents reads what PagerDuty would show after all messages.
func openIncidents(messages []map[string]any) (all, open int) {
	last := map[string]any{}
	for _, m := range messages {
		last[m["dedup_key"].(string)] = m["event_action"]
	}
	for _, action := range last {
		if action == "trigger" {
			open++
		}
	}
	return len(last), open
}

// Alerts that were closed while PagerDuty was away must not call anybody later.
func TestClosedAlertsStayClosedAfterAnOutage(t *testing.T) {
	quickOutputs(t)
	t.Setenv("PD_KEY", "k")
	up := false
	s := newTicketServer(t, func(*http.Request, int) (int, string) {
		if !up {
			return 503, ""
		}
		return 202, "{}"
	})
	out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "oncall", Type: "pagerduty", URL: s.URL, TokenEnv: "PD_KEY", MaxPerHour: 1000})
	resolve := func(a *Alert) {
		c := *a
		c.Status = AlertStatusResolved
		out.Changed(&c)
	}
	var all []*Alert
	for i := range 20 {
		all = append(all, testAlert(fmt.Sprint("a", i)))
		out.Send(all[i])
	}
	time.Sleep(200 * time.Millisecond)
	for _, a := range all {
		resolve(a)
	}
	s.mu.Lock()
	up, s.bodies = true, nil
	s.mu.Unlock()
	for range 30 { // and closed at once while it answers
		a := testAlert("b")
		out.Send(a)
		resolve(a)
	}
	waitFor(t, "all sent", func() bool { return out.Stats()[0]["sent"] == uint64(100) })
	if _, open := openIncidents(s.posted(t, 50)); open != 0 {
		t.Errorf("%d closed alerts are open incidents", open)
	}
}

// A reminder about an alert that nobody took belongs to its incident.
func TestRemindersStayWithTheirIncident(t *testing.T) {
	quickOutputs(t)
	t.Setenv("PD_KEY", "k")
	for _, severity := range []Severity{SeverityHigh, SeverityMedium} {
		s := newTicketServer(t, func(*http.Request, int) (int, string) { return 202, "{}" })
		out := startOutputs(t, zerolog.Nop(), "", OutputConfig{Name: "oncall", Type: "pagerduty", URL: s.URL, TokenEnv: "PD_KEY"})
		p := NewAlertPipeline(zerolog.Nop(), 10)
		p.AddHandler(out.Send)
		p.OnStatus(out.Changed)
		cfg := DefaultEscalationConfig()
		cfg.Enabled = true
		for k, v := range cfg.Timeouts {
			v.Timeout = 30 * time.Millisecond
			cfg.Timeouts[k] = v
		}
		em := NewEscalationManager(zerolog.Nop(), cfg, p)
		p.AddHandler(em.Track)
		a := testAlert("Brute Force")
		a.Severity = severity
		p.Process(a)
		s.posted(t, 1)
		time.Sleep(200 * time.Millisecond)
		p.UpdateAlertStatus(a.ID, AlertStatusResolved)
		waitFor(t, "closed", func() bool {
			_, open := openIncidents(s.posted(t, 1))
			return open == 0
		})
		got := s.posted(t, 1)
		if incidents, _ := openIncidents(got); incidents != 1 || len(got) < 2 {
			t.Errorf("%s: %d incidents for one alert: %v", severity, incidents, got)
		}
		em.Stop()
	}
}

// A search that fails says nothing about the ticket, and a record of somebody
// else is not ours.
func TestServiceNowSearchDecides(t *testing.T) {
	t.Setenv("SN", "u:p")
	for _, code := range []int{500, 503, 429} {
		quickOutputs(t)
		made, key := 0, ""
		s := newTicketServer(t, func(r *http.Request, n int) (int, string) {
			if r.Method == http.MethodGet {
				switch {
				case n == 3:
					return code, `{"error":{"message":"maximum execution time exceeded"}}`
				case made > 0:
					return 200, `{"result":[{"correlation_id":"` + key + `"}]}`
				}
				return 404, `{"error":{"message":"No Record found"}}`
			}
			made++
			return 502, ""
		})
		out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "desk", Type: "servicenow", URL: s.URL, TokenEnv: "SN"})
		a := testAlert("x")
		key = "1sec-" + a.ID
		out.Send(a)
		waitFor(t, "sent", func() bool { return out.Stats()[0]["sent"] == uint64(1) })
		if got := len(s.posted(t, 1)); got != 1 {
			t.Errorf("%d: %d tickets", code, got)
		}
	}
	s := newTicketServer(t, func(r *http.Request, _ int) (int, string) {
		if r.Method == http.MethodGet {
			return 200, `{"result":[{"correlation_id":""}]}`
		}
		return 201, `{"result":{}}`
	})
	out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "desk", Type: "servicenow", URL: s.URL, TokenEnv: "SN"})
	out.Send(testAlert("x"))
	s.posted(t, 1)
}
