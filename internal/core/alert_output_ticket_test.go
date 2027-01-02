package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type ticketServer struct {
	*httptest.Server
	mu     sync.Mutex
	asked  []string // method, path and query
	bodies []map[string]any
	auth   string
	answer func(r *http.Request, n int) (int, string) // n counts requests, from 1
}

func newTicketServer(t *testing.T, answer func(r *http.Request, n int) (int, string)) *ticketServer {
	s := &ticketServer{answer: answer}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		data, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(data, &body)
		s.asked, s.auth = append(s.asked, r.Method+" "+r.URL.RequestURI()), r.Header.Get("Authorization")
		if r.Method == http.MethodPost {
			s.bodies = append(s.bodies, body)
		}
		code, text := s.answer(r, len(s.asked))
		w.WriteHeader(code)
		_, _ = io.WriteString(w, text)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *ticketServer) posted(t *testing.T, n int) []map[string]any {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		got := append([]map[string]any{}, s.bodies...)
		s.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(end) {
			t.Fatalf("%d messages, want %d: %v", len(got), n, got)
		}
	}
}

func TestPagerDutyOpensAndCloses(t *testing.T) {
	quickOutputs(t)
	t.Setenv("PD_KEY", "routing-1")
	s := newTicketServer(t, func(*http.Request, int) (int, string) { return 202, `{"status":"success"}` })
	out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "oncall", Type: "pagerduty", URL: s.URL, TokenEnv: "PD_KEY"})
	p := NewAlertPipeline(zerolog.Nop(), 10)
	p.AddHandler(out.Send)
	p.OnStatus(out.Changed)

	a := testAlert("Brute Force")
	a.Description = `tried. Command: mysql -pS3cretWord`
	a.Metadata["raw"] = "raw-record-77"
	p.Process(a)
	quiet := testAlert("Less serious")
	quiet.Severity = SeverityMedium
	p.Process(quiet)
	p.UpdateAlertStatus(a.ID, AlertStatusAcknowledged)
	p.UpdateAlertStatus(quiet.ID, AlertStatusResolved)
	p.UpdateAlertStatus(a.ID, AlertStatusFalsePositive)
	got := s.posted(t, 3)
	for i, want := range []string{"trigger", "acknowledge", "resolve"} {
		if got[i]["event_action"] != want || got[i]["routing_key"] != "routing-1" || got[i]["dedup_key"] != "1sec-"+a.ID {
			t.Errorf("message %d: %v, want %s", i, got[i], want)
		}
	}
	if len(got) != 3 || s.asked[0] != "POST /v2/enqueue" || s.auth != "" {
		t.Errorf("%d messages to %v, %q", len(got), s.asked, s.auth)
	}
	event, _ := got[0]["payload"].(map[string]any)
	text := fmt.Sprint(event)
	if event["severity"] != "error" || event["summary"] != "Brute Force" || event["source"] == "" || !strings.Contains(text, "203.0.113.9") || !strings.Contains(text, "root") {
		t.Errorf("%v", event)
	}
	if strings.Contains(text, "S3cretWord") || strings.Contains(text, "raw-record-77") {
		t.Errorf("more than needed leaves: %s", text)
	}
}

// A flood opens a limited number of incidents, says so once, and does not hide
// a more serious alert.
func TestTicketsHaveAnHourlyLimit(t *testing.T) {
	quickOutputs(t)
	t.Setenv("PD_KEY", "routing-1")
	s := newTicketServer(t, func(*http.Request, int) (int, string) { return 202, "{}" })
	out := startOutputs(t, zerolog.Nop(), "", OutputConfig{Name: "oncall", Type: "pagerduty", URL: s.URL, TokenEnv: "PD_KEY", MaxPerHour: 3})
	for i := range 20 {
		out.Send(testAlert(fmt.Sprint("flood ", i)))
	}
	worse := testAlert("Worse")
	worse.Severity = SeverityCritical
	out.Send(worse)
	got := s.posted(t, 5)
	time.Sleep(50 * time.Millisecond)
	var titles []string
	for _, m := range s.posted(t, len(got)) {
		titles = append(titles, m["payload"].(map[string]any)["summary"].(string))
	}
	if want := "flood 0|flood 1|flood 2|More than 3 HIGH alerts within an hour|Worse"; strings.Join(titles, "|") != want {
		t.Errorf("%q", titles)
	}
	if row := out.Stats()[0]; row["held_by_hourly_limit"] != uint64(17) {
		t.Errorf("%v", row)
	}
}

func TestServiceNowOpensOneTicket(t *testing.T) {
	quickOutputs(t)
	t.Setenv("SN_LOGIN", "onesec:pw")
	exists := false
	s := newTicketServer(t, func(r *http.Request, n int) (int, string) {
		switch {
		case n == 1: // asleep
			return 200, "<html>Your instance is hibernating</html>"
		case r.Method == http.MethodGet && exists:
			return 200, `{"result":[{"correlation_id":"` + strings.TrimPrefix(r.URL.Query().Get("sysparm_query"), "correlation_id=") + `"}]}`
		case r.Method == http.MethodGet:
			return 200, `{"result":[]}`
		}
		exists = true
		if n == 3 {
			return 502, "" // made, but the answer is lost
		}
		return 201, `{"result":{"number":"INC1"}}`
	})
	out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "desk", Type: "servicenow", URL: s.URL, TokenEnv: "SN_LOGIN"})
	a := testAlert("Brute Force")
	out.Send(a)
	waitFor(t, "one ticket", func() bool { return out.Stats()[0]["sent"] == uint64(1) })
	out.Changed(a)
	got := s.posted(t, 1)
	if len(got) != 1 || got[0]["short_description"] != "1-SEC: Brute Force" || got[0]["impact"] != "2" || got[0]["urgency"] != "1" || got[0]["correlation_id"] != "1sec-"+a.ID ||
		!strings.Contains(got[0]["description"].(string), "1sec alerts get "+a.ID) {
		t.Errorf("%v", got)
	}
	if want := "GET /api/now/table/incident?sysparm_fields=correlation_id&sysparm_limit=1&sysparm_query=correlation_id%3D1sec-" + a.ID; s.asked[1] != want || s.auth != "Basic b25lc2VjOnB3" {
		t.Errorf("%q %q", s.asked, s.auth)
	}
	if s.asked[2] != "POST /api/now/table/incident" || len(s.asked) != 4 {
		t.Errorf("%q", s.asked)
	}
}

// An account that may create records but not read them still opens tickets.
func TestServiceNowWithoutReadRight(t *testing.T) {
	quickOutputs(t)
	t.Setenv("SN_LOGIN", "tok")
	s := newTicketServer(t, func(r *http.Request, _ int) (int, string) {
		if r.Method == http.MethodGet {
			return 403, `{"error":{}}`
		}
		return 201, `{"result":{}}`
	})
	out := startOutputs(t, zerolog.Nop(), "", OutputConfig{Name: "desk", Type: "servicenow", URL: s.URL + "/api/now/table/sn_si_incident", TokenEnv: "SN_LOGIN", Auth: "bearer", MinSeverity: "low"})
	a := testAlert("x")
	a.Severity = SeverityLow
	out.Send(a)
	if got := s.posted(t, 1); got[0]["impact"] != "3" || s.auth != "Bearer tok" || !strings.HasSuffix(s.asked[1], "sn_si_incident") {
		t.Errorf("%v %q %q", got, s.auth, s.asked)
	}
}

func TestTicketOutputSettings(t *testing.T) {
	for name, c := range map[string]struct {
		o    OutputConfig
		want string
	}{
		"pagerduty needs only a key": {OutputConfig{Type: "pagerduty", TokenEnv: "K"}, ""},
		"the EU address":             {OutputConfig{Type: "pagerduty", TokenEnv: "K", URL: "https://events.eu.pagerduty.com"}, ""},
		"no key":                     {OutputConfig{Type: "pagerduty"}, "token_env is required"},
		"auth is not for pagerduty":  {OutputConfig{Type: "pagerduty", TokenEnv: "K", Auth: "basic"}, "not a setting"},
		"no instance":                {OutputConfig{Type: "servicenow", TokenEnv: "K"}, "https://"},
		"plain http":                 {OutputConfig{Type: "servicenow", TokenEnv: "K", URL: "http://corp.service-now.com"}, "https"},
		"auth":                       {OutputConfig{Type: "servicenow", TokenEnv: "K", URL: "https://corp.service-now.com", Auth: "apikey"}, "basic or bearer"},
		"jira":                       {OutputConfig{Type: "jira", TokenEnv: "K", URL: "https://corp.atlassian.net", Project: "SEC", IssueType: "Security Incident"}, ""},
		"jira without a project":     {OutputConfig{Type: "jira", TokenEnv: "K", URL: "https://corp.atlassian.net"}, "project"},
		"a project by its name":      {OutputConfig{Type: "jira", TokenEnv: "K", URL: "https://corp.atlassian.net", Project: `S" OR x`}, "project"},
		"a full address":             {OutputConfig{Type: "jira", TokenEnv: "K", URL: "https://corp.atlassian.net/rest/api/3/issue", Project: "SEC"}, "start of the address"},
		"project is for jira":        {OutputConfig{Type: "servicenow", TokenEnv: "K", URL: "https://corp.service-now.com", Project: "SEC"}, "not a setting"},
		"severity":                   {OutputConfig{Type: "servicenow", TokenEnv: "K", URL: "https://corp.service-now.com", MinSeverity: "bad"}, "min_severity"},
		"limit":                      {OutputConfig{Type: "pagerduty", TokenEnv: "K", MaxPerHour: 5000}, "max_per_hour"},
	} {
		c.o.Name = "x"
		if got := strings.Join(outputIssues([]OutputConfig{c.o}), "; "); c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	t.Setenv("K", "k")
	if s, err := newHTTPOutput(OutputConfig{Type: "pagerduty", TokenEnv: "K"}); err != nil || s.url != pagerDutyURL {
		t.Errorf("%v %v", s, err)
	}
}
