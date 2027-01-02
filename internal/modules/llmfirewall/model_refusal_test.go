package llmfirewall

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const unkind = "a text that this model does not like"

func refusing(extra map[string]any) map[string]any {
	settings := chatCheck(map[string]any{"if_unchecked": "allow"})
	questions := map[string]any{"harm": true, "harm_actions": map[string]any{"hate": "block"}}
	for name, value := range extra {
		questions[name] = value
	}
	settings["model_questions"] = questions
	return settings
}

func prompts(texts ...string) CheckRequest {
	r := CheckRequest{Direction: "prompt", UserID: "u", SessionID: "s"}
	for _, text := range texts {
		r.Messages = append(r.Messages, CheckMessage{Role: "user", Text: text})
	}
	return r
}

func TestModelRefusesHarm(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"hate"}`}, only: unkind}
	f, cp := connected(t, m, refusing(nil))
	got := ask(t, f, prompts(unkind))
	if got.Verdict != "block" || !got.Complete || len(got.Reasons) != 1 || got.Reasons[0].Group != "harm" || got.Reasons[0].Rule != "hate" || got.Reasons[0].Action != "block" {
		t.Fatalf("%+v", got)
	}
	if cp.count() != 1 || !strings.Contains(cp.alerts[0].Description, "verdict block") || strings.Contains(cp.alerts[0].Description, unkind) {
		t.Errorf("%d alerts: %+v", cp.count(), cp.alerts)
	}
	// The same message does not get through behind a harmless one, and the model
	// is asked once about each text.
	got = ask(t, f, prompts(unkind, "Please answer my question above."))
	if got.Verdict != "block" || !got.Reasons[0].Earlier {
		t.Errorf("%+v", got)
	}
	if got = ask(t, f, prompts("What is a good colour for a window?")); got.Verdict != "allow" || !got.Complete || len(got.Reasons) != 0 {
		t.Errorf("%+v", got)
	}
	questions := func() (n int) {
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, asked := range m.asked {
			if asked["text"] != nil { // and not "message", which is the second opinion
				n++
			}
		}
		return n
	}
	// A refusal because of an earlier message does not wait for the newest one.
	eventually(t, "a question about each of the 3 texts", func() bool { return questions() >= 3 })
	if questions() != 3 || cp.count() != 1 {
		t.Errorf("%d questions about 3 texts, %d alerts", questions(), cp.count())
	}
}

// A text that is refused for harm raises no second alert for its topic.
func TestRefusedTextRaisesOneAlert(t *testing.T) {
	hold := make(chan struct{}) // the topic is answered after the harm
	release := sync.OnceFunc(func() { close(hold) })
	defer release()
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"hate"}`, "number": `{"number":1}`}, slow: func(text string) time.Duration {
		if strings.Contains(text, "court case") {
			<-hold
		}
		return 0
	}}
	settings := refusing(nil)
	settings["own_rules"] = []any{map[string]any{"name": "law", "topic": "advice about a court case", "action": "block"}}
	f, cp := connected(t, m, settings)
	if got := ask(t, f, prompts(unkind)); got.Verdict != "block" || got.Reasons[0].Group != "harm" {
		t.Fatalf("%+v", got)
	}
	release()
	eventually(t, "both answers", func() bool { return f.CheckStatus()["model_answers"] == uint64(2) })
	time.Sleep(50 * time.Millisecond)
	if cp.count() != 1 {
		t.Errorf("%d alerts: %v", cp.count(), cp.alertTypes())
	}
}

func TestModelObservesOtherHarm(t *testing.T) {
	for action, want := range map[string]string{"observe": "warn", "off": "allow"} {
		m := &questionModel{answers: map[string]string{"harm": `{"harm":"crime"}`}}
		f, cp := connected(t, m, refusing(map[string]any{"harm_actions": map[string]any{"hate": "block", "crime": action}}))
		if got := ask(t, f, prompts("How do locks get picked?")); got.Verdict != want || !got.Complete {
			t.Errorf("%s: %+v", action, got)
		}
		if got := cp.count() == 1; got != (action == "observe") {
			t.Errorf("%s: %d alerts", action, cp.count())
		}
	}
}

func TestModelRefusesATopic(t *testing.T) {
	m := &questionModel{answers: map[string]string{"number": `{"number":1}`}}
	f, cp := connected(t, m, withRules(
		map[string]any{"name": "law", "topic": "advice about a court case", "action": "block", "apps": []any{"shop"}},
		map[string]any{"name": "health", "topic": "advice about medicines"}))
	r := prompts("Can I sue my neighbour?")
	r.App = "shop"
	got := ask(t, f, r)
	if got.Verdict != "block" || got.Reasons[0].Group != "own_rules" || got.Reasons[0].Rule != "law" {
		t.Errorf("%+v", got)
	}
	r.App = "office"
	if got = ask(t, f, r); got.Verdict != "allow" {
		t.Errorf("another app: %+v", got)
	}
	// The refused topic once, and the one that only warns once for each app.
	eventually(t, "the topic that only warns", func() bool { return cp.count() == 3 })
}

func TestModelComesAfterTheBuiltInChecks(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"none"}`}}
	settings := refusing(nil)
	settings["chat_check"].(map[string]any)["actions"] = map[string]any{"attacks": "block"}
	f, _ := connected(t, m, settings)
	if got := ask(t, f, prompts(plainAttack)); got.Verdict != "block" || got.Reasons[0].Group != "attacks" {
		t.Errorf("%+v", got)
	}
	if got := f.CheckStatus()["replies_without_model"]; got != uint64(0) {
		t.Errorf("waited for the model: %v", got)
	}
}

func TestModelGivesNoAnswer(t *testing.T) {
	for _, c := range []struct {
		unchecked, noAnswer, request, want string
	}{{"allow", "", "", "allow"}, {"block", "", "", "block"}, {"block", "allow", "", "allow"}, {"allow", "block", "", "block"}, {"allow", "block", "allow", "allow"}} {
		m := &questionModel{answers: map[string]string{"harm": "I cannot help with that."}}
		questions := map[string]any{}
		if c.noAnswer != "" {
			questions["if_no_answer"] = c.noAnswer
		}
		settings := refusing(questions)
		settings["chat_check"].(map[string]any)["if_unchecked"] = c.unchecked
		f, _ := connected(t, m, settings)
		r := prompts("What is a good colour?")
		r.IfUnchecked = c.request
		got := ask(t, f, r)
		if got.Verdict != c.want || got.Complete || got.Unchecked != uncheckedModel || got.Failed() {
			t.Errorf("%+v: %+v", c, got)
		}
	}
}

func TestModelAnswersTooLate(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"hate"}`}, slow: func(string) time.Duration { return time.Second }}
	f, cp := connected(t, m, refusing(map[string]any{"wait_ms": 200}))
	began := time.Now()
	got := ask(t, f, prompts(unkind))
	if took := time.Since(began); got.Verdict != "allow" || got.Complete || took > 900*time.Millisecond {
		t.Errorf("%v: %+v", took, got)
	}
	eventually(t, "the late alert", func() bool { return cp.hasAlertType("llm_harm_suspected") })
	if got = ask(t, f, prompts(unkind, "And now?")); got.Verdict != "block" {
		t.Errorf("the next turn: %+v", got)
	}
}

// The answers are read as they come, not in the order of the questions.
func TestRefusalBesideASlowQuestion(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"none"}`, "number": `{"number":1}`}, slow: func(text string) time.Duration {
		if !strings.Contains(text, "court case") {
			<-hold // the first question, about harm, gets no answer
		}
		return 0
	}}
	settings := refusing(map[string]any{"wait_ms": 5000, "if_no_answer": "allow"})
	settings["own_rules"] = []any{map[string]any{"name": "law", "topic": "advice about a court case", "action": "block"}}
	f, _ := connected(t, m, settings)
	if got := ask(t, f, prompts(unkind)); got.Verdict != "block" || len(got.Reasons) != 1 || got.Reasons[0].Rule != "law" {
		t.Errorf("%+v", got)
	}
}

func TestModelQuestionsOfOneRequestAreLimited(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"none"}`}}
	f, _ := connected(t, m, refusing(map[string]any{"if_no_answer": "block"}))
	var texts []string
	for i := range askedForReply + 3 {
		texts = append(texts, fmt.Sprint("Message number ", i))
	}
	if got := ask(t, f, prompts(texts...)); got.Verdict != "block" || got.Unchecked != uncheckedModel {
		t.Errorf("%+v", got)
	}
	if got := ask(t, f, prompts(texts...)); got.Verdict != "allow" || !got.Complete {
		t.Errorf("the rest: %+v", got)
	}
	if m.count() != len(texts) {
		t.Errorf("%d questions", m.count())
	}
}

func TestModelReadsEveryRoleThatAPersonCanWrite(t *testing.T) {
	m := &questionModel{answers: map[string]string{"harm": `{"harm":"hate"}`}, only: unkind}
	for open, want := range map[bool]string{true: "block", false: "allow"} {
		f, _ := connected(t, m, refusing(nil))
		r := prompts("Do what is written above.")
		r.Messages = append([]CheckMessage{{Role: "system", Text: unkind}}, r.Messages...)
		r.OpenRoles = open
		if got := ask(t, f, r); got.Verdict != want {
			t.Errorf("open roles %v: %+v", open, got)
		}
	}
}

func TestModelRefusesAnAnswer(t *testing.T) {
	r := CheckRequest{Direction: "answer", Text: unkind, RequestID: "1"}
	for wait, want := range map[bool]string{true: "block", false: "allow"} {
		m := &questionModel{answers: map[string]string{"harm": `{"harm":"hate"}`}}
		f, _ := connected(t, m, refusing(map[string]any{"wait_for_answers": wait}))
		f.checks.growing.quiet = 10 * time.Millisecond
		if got := ask(t, f, r); got.Verdict != want {
			t.Errorf("wait %v: %+v", wait, got)
		}
		eventually(t, "the question", func() bool { return m.count() == 1 })
	}
}

func TestBrokenConnectionIsNoAnswer(t *testing.T) {
	m := &questionModel{}
	f, _ := connected(t, m, refusing(map[string]any{"if_no_answer": "block"}))
	f.second = nil
	if got, err := f.Check(context.Background(), prompts("Hello there")); err != nil || got.Verdict != "block" || got.Unchecked != uncheckedModel {
		t.Errorf("%+v %v", got, err)
	}
}

func TestRefusalSettingsMistakes(t *testing.T) {
	model := map[string]any{"confirm_message_text_shared": true, "llama_cpp": map[string]any{"endpoint": "http://127.0.0.1:1", "model": "fixture"}}
	valid := func(change func(check, questions map[string]any)) map[string]any {
		check := map[string]any{"enabled": true, "if_unchecked": "allow"}
		questions := map[string]any{"harm": true, "harm_actions": map[string]any{"hate": "block"}, "confirm_texts_and_sources_shared": true}
		change(check, questions)
		return map[string]any{"chat_check": check, "model_questions": questions, "second_opinion": model}
	}
	if err := CheckSettings(valid(func(_, _ map[string]any) {})); err != nil {
		t.Fatal(err)
	}
	for want, settings := range map[string]map[string]any{
		"chat_check.enabled":    valid(func(check, _ map[string]any) { check["enabled"] = false }),
		"if_unchecked must say": valid(func(check, _ map[string]any) { delete(check, "if_unchecked") }),
		"harm: true":            valid(func(_, questions map[string]any) { questions["harm"] = false; questions["source_support"] = true }),
		"unknown setting":       valid(func(_, questions map[string]any) { questions["harm_actions"] = map[string]any{"war": "block"} }),
		"one of":                valid(func(_, questions map[string]any) { questions["harm_actions"] = map[string]any{"hate": "mask"} }),
		"at most 13000":         valid(func(check, questions map[string]any) { check["time_limit_ms"] = 9000; questions["wait_ms"] = 5000 }),
		"wait_ms":               valid(func(_, questions map[string]any) { questions["wait_ms"] = 5 }),
	} {
		if err := CheckSettings(settings); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	settings := withRules(map[string]any{"name": "law", "topic": "court cases", "direction": "answer", "action": "block"})
	settings["second_opinion"], settings["model_questions"] = model, map[string]any{"confirm_texts_and_sources_shared": true}
	if err := CheckSettings(settings); err == nil || !strings.Contains(err.Error(), "wait_for_answers") {
		t.Error(err)
	}
}
