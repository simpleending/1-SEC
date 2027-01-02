package core

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

// jiraServer behaves like Jira as its documentation says. cloud takes the old
// search away, as Jira Cloud did.
func jiraServer(t *testing.T, cloud bool, lose int) (*ticketServer, *int) {
	made := 0
	var labels []any
	var s *ticketServer
	s = newTicketServer(t, func(r *http.Request, _ int) (int, string) {
		switch {
		case r.URL.Path == "/jira/rest/api/2/search/jql" && !cloud:
			return 404, "<html>not here</html>"
		case r.URL.Path == "/jira/rest/api/2/search" && cloud:
			return 410, `{"errorMessages":["The requested API has been removed."]}`
		case strings.HasPrefix(r.URL.Path, "/jira/rest/api/2/search"):
			if len(labels) == 3 && strings.Contains(r.URL.Query().Get("jql"), labels[2].(string)) {
				return 200, `{"issues":[{"id":"1","key":"SEC-1","fields":{"labels":["1-SEC","` + labels[2].(string) + `"]}}]}`
			}
			return 200, `{"issues":[]}`
		}
		made++
		labels, _ = s.bodies[len(s.bodies)-1]["fields"].(map[string]any)["labels"].([]any)
		if made == lose {
			return 502, "" // made, but the answer is lost
		}
		return 201, `{"id":"1","key":"SEC-1"}`
	})
	return s, &made
}

func TestJiraOpensOneIssue(t *testing.T) {
	quickOutputs(t)
	t.Setenv("JIRA", "ana@corp.example:tok")
	for name, cloud := range map[string]bool{"cloud": true, "data center": false} {
		s, made := jiraServer(t, cloud, 1)
		out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "tickets", Type: "jira", URL: s.URL + "/jira/", Project: "SEC", TokenEnv: "JIRA"})
		a := testAlert("Brute Force " + strings.Repeat("x", 400))
		a.Description = "tried {NoFormat:title=x} [~admin] [click|https://bad.example]"
		out.Send(a)
		waitFor(t, "one issue", func() bool { return out.Stats()[0]["sent"] == uint64(1) })
		out.Changed(a)
		fields, _ := s.posted(t, 1)[0]["fields"].(map[string]any)
		text, _ := fields["description"].(string)
		if *made != 1 || fields["project"].(map[string]any)["key"] != "SEC" || fields["issuetype"].(map[string]any)["name"] != "Task" ||
			!strings.HasPrefix(fields["summary"].(string), "1-SEC: Brute Force") || len(fields["summary"].(string)) > 255 || s.auth != "Basic YW5hQGNvcnAuZXhhbXBsZTp0b2s=" {
			t.Errorf("%s: %d issues, %q, %v", name, *made, s.auth, fields)
		}
		if !strings.HasPrefix(text, "{noformat}\n") || !strings.HasSuffix(text, "\n{noformat}") || strings.Count(strings.ToLower(text), "{noformat") != 2 || !strings.Contains(text, "1sec alerts get "+a.ID) {
			t.Errorf("%s: %q", name, text)
		}
		_, query, _ := strings.Cut(s.asked[0], "?")
		if q, _ := url.ParseQuery(query); q.Get("jql") != `project = "SEC" AND labels = "1sec-`+a.ID+`"` {
			t.Errorf("%s: %q", name, s.asked)
		}
	}
}

func TestJiraSaysWhatIsWrong(t *testing.T) {
	quickOutputs(t)
	t.Setenv("JIRA", "tok")
	s := newTicketServer(t, func(r *http.Request, _ int) (int, string) {
		if r.Method == http.MethodGet {
			return 200, `{"issues":[]}`
		}
		return 400, `{"errorMessages":[],"errors":{"labels":"Field 'labels' cannot be set. It is not on the appropriate screen, or unknown."}}`
	})
	out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "tickets", Type: "jira", URL: s.URL, Project: "SEC", IssueType: "Security Incident", TokenEnv: "JIRA", Auth: "bearer"})
	out.Send(testAlert("x"))
	waitFor(t, "the reason", func() bool {
		text, _ := out.Stats()[0]["last_error"].(string)
		return strings.Contains(text, "HTTP 400: labels: Field 'labels' cannot be set")
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth != "Bearer tok" {
		t.Error(s.auth)
	}
}

// A page that is not Jira must not count as a ticket.
func TestJiraNeedsAnAnswerOfJira(t *testing.T) {
	quickOutputs(t)
	t.Setenv("JIRA", "tok")
	s := newTicketServer(t, func(*http.Request, int) (int, string) { return 200, "<html>Sign in</html>" })
	out := startOutputs(t, zerolog.Nop(), t.TempDir(), OutputConfig{Name: "tickets", Type: "jira", URL: s.URL, Project: "SEC", TokenEnv: "JIRA"})
	out.Send(testAlert("x"))
	waitFor(t, "the reason", func() bool {
		text, _ := out.Stats()[0]["last_error"].(string)
		return strings.Contains(text, "does not come from Jira")
	})
	if got := s.posted(t, 0); len(got) != 0 {
		t.Errorf("posted %v", got)
	}
}
