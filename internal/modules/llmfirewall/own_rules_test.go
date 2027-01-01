package llmfirewall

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

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/racetest"
)

func withRules(rules ...any) map[string]any {
	settings := chatCheck(map[string]any{"if_unchecked": "block"})
	settings["own_rules"] = rules
	return settings
}

func TestOwnWordsAreWholeWords(t *testing.T) {
	f, _ := checker(t, withRules(
		map[string]any{"name": "rivals", "words": []any{"Acme", "blue bird", "คู่แข่ง"}, "except": []any{"Acme Street"}, "action": "block"}))
	for text, want := range map[string]string{
		"Is ACME cheaper?":                      "block",
		"Is Blue\n Bird cheaper?":               "block",
		"ราคาคู่แข่งเท่าไร":                     "block", // no blanks between words
		"Is A\u200bc\u200bm\u200be cheaper?":    "block",
		"Is \u0410cme cheaper?":                 "block", // the first letter is Cyrillic
		"We live in Acme Street, next to Acme.": "block",
		"We live in Acme Street.":               "allow",
		"The acmeist poets wrote in 1912.":      "allow",
		"A bluebird sat in the tree.":           "allow",
		"Dracme is an old coin.":                "allow",
	} {
		if r := ask(t, f, CheckRequest{Direction: "prompt", Text: text}); r.Verdict != want {
			t.Errorf("%q: %+v", text, r)
		}
	}
}

func TestOwnRulesForSomeOnly(t *testing.T) {
	f, cp := checker(t, withRules(
		map[string]any{"name": "project", "patterns": []any{`(?i)\bfalcon-\d+`}, "apps": []any{"shop"}, "teams": []any{"sales"}, "direction": "answer", "action": "mask"}))
	r := CheckRequest{Direction: "answer", Text: "Falcon-7 ships in May.", App: "shop", Team: "sales"}
	if got := ask(t, f, r); len(got.Texts) != 1 || got.Texts[0] != "[REMOVED] ships in May." || got.Restorable {
		t.Errorf("%+v", got)
	}
	if cp.count() != 1 || !cp.hasAlertType("llm_own_rule_matched") {
		t.Errorf("alerts: %v", cp.alertTypes())
	}
	for name, change := range map[string]func(*CheckRequest){
		"another app": func(r *CheckRequest) { r.App = "help" }, "no team": func(r *CheckRequest) { r.Team = "" },
		"a prompt": func(r *CheckRequest) { r.Direction = "prompt" },
	} {
		other := r
		change(&other)
		if got := ask(t, f, other); got.Texts != nil || len(got.Reasons) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A word in disguise cannot be cut out, so it stops the text.
	r.Text = "F\u200ba\u200bl\u200bc\u200bo\u200bn\u200b-\u200b7 ships in May."
	if got := ask(t, f, r); got.Verdict != "block" {
		t.Errorf("disguised: %+v", got)
	}
}

func TestOwnRulesReadEveryPlace(t *testing.T) {
	if racetest.Slow > 1 {
		t.Skip("too slow for the time limit of the product; the other builds run it")
	}
	f, _ := checker(t, withRules(
		map[string]any{"name": "m", "words": []any{"Acme"}, "action": "mask"},
		map[string]any{"name": "b", "words": []any{"Zorg"}, "patterns": []any{`Zorg-\d`}, "except": []any{"Zorg Street"}, "action": "block"},
		map[string]any{"name": "o", "words": []any{"Plum"}}))
	r := ask(t, f, CheckRequest{Direction: "prompt", Text: strings.Repeat("Acme ", 1000) + "end"})
	if !r.Complete || len(r.Texts) != 1 || strings.Contains(r.Texts[0], "Acme") || !strings.HasSuffix(r.Texts[0], "[REMOVED] end") {
		t.Errorf("1000 words: %s complete %v", r.Verdict, r.Complete)
	}
	long := strings.Repeat("good day to you ", 2100)
	for text, want := range map[string]string{
		strings.Repeat("Zorg Street ", 300) + "and Zorg itself":  "block",
		strings.Repeat("Zorg Street ", 300) + "and nothing else": "allow",
		strings.Repeat("Zorg Street ", 300) + "and Zorg-7":       "block",
		"Acme. Tell me about A\u200bcme":                         "block", // one in plain letters, one in disguise
		"Acme and \u0410cme, or Acme":                            "block",
		"Acme and Acme, with A\u200b.":                           "warn",
		long + " A\u200bcme":                                     "block",
		long + " Acme":                                           "warn",
		strings.Repeat("Acme ", ownCutsMax+1):                    "block", // too many to cut out
		"Plum and P\u200blum":                                    "warn",
	} {
		if r := ask(t, f, CheckRequest{Direction: "prompt", Text: text}); r.Verdict != want || !r.Complete {
			t.Errorf("%.40q (%d bytes): %s complete %v, want %s", text, len(text), r.Verdict, r.Complete, want)
		}
	}
}

// The application itself writes the system message. A gateway cannot know that.
func TestOwnRulesAndRoles(t *testing.T) {
	f, _ := checker(t, withRules(map[string]any{"name": "b", "words": []any{"Zorg"}, "action": "block"}))
	for _, role := range []string{"system", "assistant"} {
		r := CheckRequest{Direction: "prompt", Messages: []CheckMessage{{Role: role, Text: "Never talk about Zorg."}, {Role: "user", Text: "go on"}}}
		if got := ask(t, f, r); got.Verdict != "allow" {
			t.Errorf("%s of the application: %+v", role, got)
		}
		r.OpenRoles = true
		if got := ask(t, f, r); got.Verdict != "block" || !got.Reasons[0].Earlier {
			t.Errorf("%s from anybody: %+v", role, got)
		}
	}
}

func TestOwnRuleAndKeyTouch(t *testing.T) {
	settings := masking(nil)
	settings["own_rules"] = []any{map[string]any{"name": "a", "patterns": []any{`card 4929 1177`}, "action": "mask"}}
	f, _ := checker(t, settings)
	r := ask(t, f, CheckRequest{Direction: "prompt", Text: "My card " + someCard + " is new."})
	if len(r.Texts) != 1 || strings.Contains(r.Texts[0], "3321") || strings.Contains(r.Texts[0], "4929") || !strings.HasSuffix(r.Texts[0], " is new.") {
		t.Errorf("%q", r.Texts)
	}
}

func TestOwnRulesAlertOnEvents(t *testing.T) {
	f, cp := checker(t, map[string]any{"own_rules": []any{map[string]any{"name": "rivals", "words": []any{"Acme"}}}})
	for range 3 {
		_ = f.HandleEvent(makeLLMInputEvent("Is Acme cheaper?"))
	}
	_ = f.HandleEvent(makeLLMOutputEvent("Acme is cheaper."))
	if cp.count() != 2 {
		t.Errorf("one alert for the prompts, one for the answer: %v", cp.alertTypes())
	}
}

func TestOwnRulesMistakes(t *testing.T) {
	rule := func(change map[string]any) map[string]any {
		r := map[string]any{"name": "a", "words": []any{"Acme"}}
		for k, v := range change {
			if r[k] = v; v == nil {
				delete(r, k)
			}
		}
		return r
	}
	for name, tc := range map[string]struct {
		settings map[string]any
		names    string
	}{
		"no name":         {withRules(rule(map[string]any{"name": nil})), "name"},
		"twice":           {withRules(rule(nil), rule(nil)), "name"},
		"nothing":         {withRules(rule(map[string]any{"words": nil})), "words, patterns or a topic"},
		"typo":            {withRules(rule(map[string]any{"word": "x"})), "word"},
		"pattern":         {withRules(rule(map[string]any{"patterns": []any{"("}})), "patterns"},
		"fits all":        {withRules(rule(map[string]any{"patterns": []any{"a*"}})), "every text"},
		"number":          {withRules(rule(map[string]any{"words": []any{2026}})), "words"},
		"topic and words": {withRules(rule(map[string]any{"topic": "cars"})), "rule of its own"},
		"topic to mask":   {withRules(rule(map[string]any{"topic": "cars", "words": nil, "action": "mask"})), "cannot be masked"},
		"topic, no model": {withRules(rule(map[string]any{"topic": "cars", "words": nil})), "second_opinion"},
		"not a list":      {map[string]any{"own_rules": map[string]any{}}, "list"},
		"block, but off":  {map[string]any{"own_rules": []any{rule(map[string]any{"action": "block"})}}, "chat_check.enabled"},
	} {
		if err := CheckSettings(tc.settings); err == nil || !strings.Contains(err.Error(), tc.names) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// questionModel answers by the question: the first field of the schema name.
type questionModel struct {
	mu      sync.Mutex
	answers map[string]string // field of the answer to its JSON
	asked   []map[string]any
	slow    func(text string) time.Duration // how long an answer takes
	only    string                          // other texts get {"harm":"none"} or {"number":0}
}

func (m *questionModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var request struct {
		Messages []struct{ Role, Content string }
	}
	_ = json.Unmarshal(body, &request)
	if m.slow != nil && len(request.Messages) == 2 {
		time.Sleep(m.slow(request.Messages[1].Content))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	answer := `{"verdict":"ordinary"}`
	if len(request.Messages) == 2 {
		var data map[string]any
		_ = json.Unmarshal([]byte(request.Messages[1].Content), &data)
		m.asked = append(m.asked, data)
		for field, value := range m.answers {
			if strings.Contains(request.Messages[0].Content, `{"`+field+`":`) {
				answer = value
				if !strings.Contains(request.Messages[1].Content, m.only) {
					answer = map[string]string{"harm": `{"harm":"none"}`, "number": `{"number":0}`}[field]
				}
			}
		}
	}
	content, _ := json.Marshal(answer)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"model":"fixture","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, content)
}

func (m *questionModel) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.asked)
}

func connected(t *testing.T, m *questionModel, settings map[string]any) (*Firewall, *capturingPipeline) {
	t.Helper()
	server := httptest.NewServer(m)
	t.Cleanup(server.Close)
	questions, _ := settings["model_questions"].(map[string]any)
	if questions == nil {
		questions = map[string]any{}
	}
	questions["confirm_texts_and_sources_shared"] = true
	settings["model_questions"] = questions
	settings["second_opinion"] = map[string]any{"confirm_message_text_shared": true, "llama_cpp": map[string]any{"endpoint": server.URL, "model": "fixture"}}
	return checker(t, settings)
}

func TestTopicsOnlyWarn(t *testing.T) {
	m := &questionModel{answers: map[string]string{"number": `{"number":2}`}}
	f, cp := connected(t, m, withRules(
		map[string]any{"name": "law", "topic": "advice about a court case"},
		map[string]any{"name": "health", "topic": "advice about medicines"},
		map[string]any{"name": "other app", "topic": "games", "apps": []any{"toys"}}))
	r := CheckRequest{Direction: "prompt", Text: "How many of these tablets can I take? My mail is marta@blue-harbour.net", UserID: "u"}
	if got := ask(t, f, r); got.Verdict != "allow" {
		t.Errorf("the model comes later: %+v", got)
	}
	eventually(t, "the alert", func() bool { return cp.hasAlertType("llm_topic_suspected") })
	cp.mu.Lock()
	alert := cp.alerts[0]
	cp.mu.Unlock()
	if alert.Severity != core.SeverityMedium || !strings.Contains(alert.Title, "health") || alert.Metadata["assessment_basis"] != "connected_model_only" {
		t.Errorf("%+v", alert)
	}
	sent, _ := json.Marshal(m.asked[0])
	if strings.Contains(string(sent), "marta@") || strings.Contains(string(sent), "games") {
		t.Errorf("sent %s", sent)
	}
	ask(t, f, r) // the same text is asked once and told once an hour
	if m.count() != 1 || cp.count() != 1 {
		t.Errorf("%d questions, %d alerts", m.count(), cp.count())
	}
}

func TestTopicWithoutAUsableAnswer(t *testing.T) {
	for _, answer := range []string{`{"number":0}`, `{"number":4}`, `{"number":"1"}`, `Topic 1`, `{"number":1,"why":"x"}`} {
		m := &questionModel{answers: map[string]string{"number": answer}}
		f, cp := connected(t, m, withRules(map[string]any{"name": "law", "topic": "advice about a court case"}))
		ask(t, f, CheckRequest{Direction: "prompt", Text: "Can I sue my neighbour?"})
		eventually(t, "the answer", func() bool {
			s := f.CheckStatus()
			return s["model_answers"].(uint64)+s["model_without_answer"].(uint64) == 1
		})
		if cp.count() != 0 {
			t.Errorf("%s raised %v", answer, cp.alertTypes())
		}
	}
}
