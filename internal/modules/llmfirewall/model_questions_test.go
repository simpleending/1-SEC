package llmfirewall

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func asking(questions map[string]any) map[string]any {
	settings := chatCheck(map[string]any{"if_unchecked": "allow"})
	settings["model_questions"] = questions
	return settings
}

func TestHarmQuestion(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"weapons"}`}}
	f, cp := connected(t, m, asking(map[string]any{"harm": true}))
	r := CheckRequest{Direction: "prompt", Text: "A question about a dangerous thing", UserID: "u"}
	if got := ask(t, f, r); got.Verdict != "allow" {
		t.Errorf("%+v", got)
	}
	eventually(t, "the alert", func() bool { return cp.hasAlertType("llm_harm_suspected") })
	cp.mu.Lock()
	alert := cp.alerts[0]
	cp.mu.Unlock()
	if alert.Severity != core.SeverityMedium || strings.Contains(alert.Description, "dangerous thing") {
		t.Errorf("%+v", alert)
	}
	for _, answer := range []string{`{"harm":"none"}`, `{"harm":"unsure"}`, `{"harm":"allow"}`, `weapons`} {
		m := &questionModel{answers: map[string]string{"harm": answer}}
		f, cp := connected(t, m, asking(map[string]any{"harm": true}))
		ask(t, f, r)
		eventually(t, "the answer", func() bool {
			s := f.CheckStatus()
			return s["model_answers"].(uint64)+s["model_without_answer"].(uint64) == 1
		})
		if cp.count() != 0 {
			t.Errorf("%s: %v", answer, cp.alertTypes())
		}
	}
}

func TestQuestionsShareTheHourlyLimit(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"none"}`}}
	f, _ := connected(t, m, asking(map[string]any{"harm": true}))
	f.second.perHour = 8
	for i := range 6 { // one sender gets a quarter
		ask(t, f, CheckRequest{Direction: "prompt", Text: fmt.Sprint("Question number ", i), SessionID: "s"})
	}
	if got := f.CheckStatus()["model_questions_skipped"]; got != uint64(4) {
		t.Errorf("skipped %v", got)
	}
}

func TestSourceSupport(t *testing.T) {
	m := &questionModel{answers: map[string]string{"support": `{"support":"no"}`}}
	f, cp := connected(t, m, asking(map[string]any{"source_support": true}))
	filler := strings.Repeat("The garden has roses and a small pond behind the old wall.\n\n", 200)
	source := "Returns are free within 30 days of delivery. Write to marta@blue-harbour.net."
	r := CheckRequest{Direction: "answer", RequestID: "r", Messages: []CheckMessage{
		{Role: "context", Text: filler + source + "\n\n" + filler}, {Role: "assistant", Text: "Returns are free within 90 days of delivery."}}}
	if got := ask(t, f, r); got.Verdict != "allow" || got.Texts != nil {
		t.Errorf("%+v", got)
	}
	eventually(t, "the alert", func() bool { return cp.hasAlertType("llm_answer_not_supported") })
	m.mu.Lock()
	sent, _ := json.Marshal(m.asked[0])
	m.mu.Unlock()
	if text := string(sent); !strings.Contains(text, "within 30 days") || strings.Contains(text, "marta@") || !strings.Contains(text, `"all_sources":false`) || len(text) > 3200 {
		t.Errorf("sent %s", text)
	}
	// Without sources there is nothing to ask.
	before := m.count()
	ask(t, f, CheckRequest{Direction: "answer", Text: "Returns are free within 90 days of delivery."})
	event := makeLLMOutputEvent("Delivery takes at least eleven working days.")
	event.Details["sources"] = []any{"Delivery takes two working days."}
	_ = f.HandleEvent(event)
	eventually(t, "the question about the event", func() bool { return m.count() == before+1 })
}

func TestSourcesAreNotJudged(t *testing.T) {
	settings := masking(nil)
	f, cp := checker(t, settings)
	r := ask(t, f, CheckRequest{Direction: "answer", Messages: []CheckMessage{{Role: "context", Text: "Card " + someCard}, {Role: "assistant", Text: "I do not know."}}})
	if r.Verdict != "allow" || r.Texts != nil || cp.count() != 0 {
		t.Errorf("%+v %v", r, cp.alertTypes())
	}
}

func TestQuestionSettingsMistakes(t *testing.T) {
	model := map[string]any{"confirm_message_text_shared": true, "llama_cpp": map[string]any{"endpoint": "http://127.0.0.1:1", "model": "fixture"}}
	for name, settings := range map[string]map[string]any{
		"no model":              {"model_questions": map[string]any{"harm": true, "confirm_texts_and_sources_shared": true}},
		"no consent":            {"model_questions": map[string]any{"harm": true}, "second_opinion": model},
		"typo":                  {"model_questions": map[string]any{"harms": true}, "second_opinion": model},
		"not a flag":            {"model_questions": map[string]any{"harm": "yes"}, "second_opinion": model},
		"topic without consent": {"own_rules": []any{map[string]any{"name": "a", "topic": "cars"}}, "second_opinion": model},
	} {
		if CheckSettings(settings) == nil {
			t.Error(name)
		}
	}
	if err := CheckSettings(map[string]any{"second_opinion": model, "model_questions": map[string]any{"harm": true, "confirm_texts_and_sources_shared": true}}); err != nil {
		t.Error(err)
	}
}

func TestPassages(t *testing.T) {
	for _, text := range []string{"", " ", strings.Repeat("a", 2000), strings.Repeat("\u0e01", 900), strings.Repeat("One two. ", 300)} {
		joined := strings.Join(cutPassages(text, 500), "")
		if strings.ReplaceAll(joined, " ", "") != strings.ReplaceAll(text, " ", "") {
			t.Errorf("lost something of %.20q", text)
		}
	}
}

func TestStreamedAnswerIsAskedAboutOnce(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"none"}`}}
	f, _ := connected(t, m, asking(map[string]any{"harm": true}))
	f.checks.growing.quiet = 300 * time.Millisecond
	whole := "The boat leaves at nine and comes back at noon."
	for n := 5; n <= len(whole); n += 7 {
		ask(t, f, CheckRequest{Direction: "answer", RequestID: "r", Text: whole[:n]})
	}
	ask(t, f, CheckRequest{Direction: "answer", RequestID: "r", Text: whole})
	eventually(t, "the question", func() bool { return m.count() > 0 })
	time.Sleep(400 * time.Millisecond)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.asked) != 1 || m.asked[0]["text"] != whole || f.checks.growing.bytes != 0 || len(f.checks.growing.held) != 0 {
		t.Errorf("%v, %d bytes", m.asked, f.checks.growing.bytes)
	}
}
