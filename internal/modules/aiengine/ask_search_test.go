package aiengine

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// filterAnswer is a whole answer with the named fields set.
func filterAnswer(set map[string]string) string {
	fields := map[string]string{}
	for _, name := range askFields {
		fields[name] = set[name]
	}
	data, _ := json.Marshal(fields)
	return string(data)
}

func TestAskSearch(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 100)
	explainedAlert(p, "Password guessed", map[string]any{"username": "kim.larsen"})
	before, _ := json.Marshal(p.GetAlerts(core.SeverityInfo, 0))
	sent, answer := "", ""
	x := newExplainer(t, explainSettings(fakeModel(t, func(w http.ResponseWriter, prompt string) {
		sent = prompt
		_, _ = io.WriteString(w, chatReply(answer))
	})), exposureBindings{})
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	x.now = func() time.Time { return now }
	ask := func(question string, show bool) SearchQuestion {
		return x.AskSearch(context.Background(), p, []string{"auth_fortress"}, question, show)
	}

	shown := ask("which sign-ins of kim.larsen failed since yesterday?", true)
	if sent != "" || shown.Usable || !strings.Contains(shown.Request, "kim.larsen") || !strings.Contains(shown.Request, "Saturday 2027-01-02T12:00") {
		t.Fatalf("show: %q %+v", sent, shown)
	}
	answer = "```json\n" + filterAnswer(map[string]string{"look_in": "events", "since": "24h", "user": "kim.larsen", "type": "login_failure", "module": "auth_fortress", "min_severity": "high"}) + "\n```"
	out := ask("which sign-ins of kim.larsen failed since yesterday?", false)
	want := map[string]string{"since": "2027-01-01T12:00:00Z", "user": "kim.larsen", "type": "login_failure", "min_severity": "HIGH"}
	if !out.Usable || out.LookIn != "events" || !maps.Equal(out.Filters, want) {
		t.Fatalf("answer: %+v", out)
	}
	if sent != shown.Request {
		t.Error("what was shown is not what was sent")
	}
	if strings.Contains(sent, "Nine failed") {
		t.Error("the model got an alert")
	}

	for name, c := range map[string]struct{ answer, reason string }{
		"prose":        {"Use the log.", "reply_rejected"},
		"a field less": {`{"look_in":"alerts"}`, "reply_rejected"},
		"more fields":  {strings.Replace(filterAnswer(map[string]string{"look_in": "alerts"}), "{", `{"run":"x",`, 1), "reply_rejected"},
		"a number":     {strings.Replace(filterAnswer(map[string]string{"look_in": "alerts"}), `"ip":""`, `"ip":7`, 1), "reply_rejected"},
		"other place":  {filterAnswer(map[string]string{"look_in": "files"}), "reply_rejected"},
		"no search":    {filterAnswer(map[string]string{"look_in": "none"}), "not_a_search"},
		"other type":   {filterAnswer(map[string]string{"look_in": "events", "type": "sign_in_bad"}), "invented_name"},
		"event type":   {filterAnswer(map[string]string{"look_in": "alerts", "type": "login_failure"}), "invented_name"},
		"other module": {filterAnswer(map[string]string{"look_in": "alerts", "module": "mail"}), "invented_name"},
		"no address":   {filterAnswer(map[string]string{"look_in": "alerts", "ip": "the server"}), "filter_rejected"},
		"no time":      {filterAnswer(map[string]string{"look_in": "alerts", "since": "last week"}), "filter_rejected"},
		"severity":     {filterAnswer(map[string]string{"look_in": "alerts", "min_severity": "bad"}), "filter_rejected"},
		"backwards":    {filterAnswer(map[string]string{"look_in": "alerts", "since": "1h", "until": "2h"}), "filter_rejected"},
	} {
		answer = c.answer
		if out := ask("what happened today?", false); out.Usable || out.Reason != c.reason || out.Message == "" || out.Filters != nil || out.LookIn != "" {
			t.Errorf("%s: %+v, want %s", name, out, c.reason)
		}
	}
	if after, _ := json.Marshal(p.GetAlerts(core.SeverityInfo, 0)); string(after) != string(before) {
		t.Error("a question changed an alert")
	}
	if c := x.Counts(); c.Asked != 14 || c.Answered != 1 || c.Unusable != 13 {
		t.Errorf("counts: %+v", c)
	}

	sent = ""
	for question, reason := range map[string]string{
		"": "question_length", "ab": "question_length", strings.Repeat("a", 501): "question_length", "a\xffbc": "question_length",
		"who used configured-secret-1": "secret_in_question", "events with password=hunter2": "secret_in_question",
	} {
		if out := ask(question, false); out.Reason != reason || sent != "" {
			t.Errorf("%q: %+v", question, out)
		}
	}
	for _, fine := range []string{"who ran " + strings.Repeat("ab12", 16), "failed password attempts of root", "what did 192.0.2.7 do?"} {
		if holdsSecret(fine, nil) {
			t.Errorf("%q is refused", fine)
		}
	}
}

func TestAskSearchNeedsConsent(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 10)
	settings := explainSettings(fakeModel(t, func(http.ResponseWriter, string) { t.Error("sent without consent") }))
	settings[alertExplainKey].(map[string]any)[explainSharedLocal] = false
	if out := newExplainer(t, settings, exposureBindings{}).AskSearch(context.Background(), p, nil, "what happened?", false); out.Reason != "sharing_not_confirmed" || !strings.Contains(out.Message, "your questions") {
		t.Errorf("%+v", out)
	}
	if out := newExplainer(t, nil, exposureBindings{}).AskSearch(context.Background(), p, nil, "what happened?", true); out.Reason != "no_model_connected" {
		t.Errorf("%+v", out)
	}
}

// A cloud model gets no name that 1-SEC knows, and its answer gets them back.
func TestAskSearchHidesNames(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 100)
	explainedAlert(p, "Password guessed", map[string]any{"username": "kim.larsen", "hostname": "pay-db-07.corp.example"})
	x := &AlertExplainer{cloud: true}
	question := `what did kim.larsen run on PAY-DB-07 from 10.1.2.3 with "project falcon"?`
	hidden := x.hiddenInQuestion(question, p.GetAlerts(core.SeverityInfo, 100))
	got := hidden.hide(question)
	for _, name := range []string{"kim", "larsen", "pay-db", "10.1.2.3", "falcon"} {
		if strings.Contains(strings.ToLower(got), name) {
			t.Errorf("sent %q: %s", name, got)
		}
	}
	types := searchTypes{events: map[string]string{"process_start": ""}}
	answer := filterAnswer(map[string]string{"look_in": "events", "user": "USER_1", "ip": "INTERNAL_ADDRESS_1", "text": "HOST_1"})
	if lookIn, filters, problem := readFilter(answer, hidden, nil, types, time.Now()); problem != "" || lookIn != "events" ||
		!maps.Equal(filters, map[string]string{"user": "kim.larsen", "ip": "10.1.2.3", "text": "PAY-DB-07"}) {
		t.Errorf("%s %v %s", lookIn, filters, problem)
	}
	if _, filters, problem := readFilter(filterAnswer(map[string]string{"look_in": "events", "user": "USER_9"}), hidden, nil, types, time.Now()); filters != nil || problem != "invented_name" {
		t.Errorf("%v %s", filters, problem)
	}
	if (&AlertExplainer{}).hiddenInQuestion(question, nil) != nil {
		t.Error("a model on this computer needs the real names")
	}
}

func TestFittingTypes(t *testing.T) {
	types := map[string]string{}
	for _, schema := range core.CanonicalEventSchemas() {
		types[schema.Type] = schema.Description
	}
	got := fittingTypes(types, "Which logins failed?", 300)
	size := 0
	for _, name := range got {
		size += len(name) + 3
	}
	if size > 300 || len(got) < 5 || !slices.Contains(got[:5], "login_failure") {
		t.Errorf("%d bytes: %v", size, got)
	}
	if all := fittingTypes(types, "x", 1<<20); len(all) != len(types) {
		t.Errorf("%d of %d", len(all), len(types))
	}
}
