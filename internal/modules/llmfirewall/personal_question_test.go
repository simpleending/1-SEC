package llmfirewall

import (
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

const (
	aboutAnn = "Please write to Ann Meyer, Gartenweg 12, 80331 Munich. Ann Meyer was born on 12.03.1985."
	annFound = `{"names":["Ann Meyer","Peter Nobody","Ann"],"addresses":["Gartenweg 12, 80331 Munich","Munich"],"birth_dates":["12.03.1985"]}`
)

func personal(actions map[string]any, more map[string]any) map[string]any {
	questions := map[string]any{"personal": true, "personal_actions": actions}
	for name, value := range more {
		questions[name] = value
	}
	return asking(questions)
}

func TestPersonalDataIsMaskedAndPutBack(t *testing.T) {
	m := &questionModel{answers: map[string]string{"names": annFound}}
	f, cp := connected(t, m, personal(map[string]any{"person_name": "mask", "street_address": "mask", "birth_date": "mask"}, nil))
	r := CheckRequest{Direction: "prompt", UserID: "u", RequestID: "r1", Messages: []CheckMessage{
		{Role: "user", Text: aboutAnn}, {Role: "assistant", Text: "I wrote to Ann Meyer."}, {Role: "user", Text: "Thanks. Write to annexe 12 too, and to Ann."}}}
	got := ask(t, f, r)
	want := []string{"Please write to [NAME_1], [ADDRESS_1]. [NAME_1] was born on [BIRTHDATE_1].", "I wrote to [NAME_1].", "Thanks. Write to annexe 12 too, and to [NAME_2]."}
	if got.Verdict != "allow" || !got.Complete || !got.Restorable || strings.Join(got.Texts, "|") != strings.Join(want, "|") {
		t.Errorf("%+v", got)
	}
	m.mu.Lock()
	for _, asked := range m.asked {
		if text, _ := asked["text"].(string); strings.Contains(text, "born") && !strings.Contains(text, "12.03.1985") {
			t.Errorf("the model did not see the date: %q", text)
		}
	}
	m.mu.Unlock()
	answer := ask(t, f, CheckRequest{Direction: "answer", UserID: "u", RequestID: "r1", Text: "The letter to [NAME_1] in [ADDRESS_1] is ready."})
	if len(answer.Texts) != 1 || answer.Texts[0] != "The letter to Ann Meyer in Gartenweg 12, 80331 Munich is ready." {
		t.Errorf("%+v", answer)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.alerts) != 1 || cp.alerts[0].Type != "llm_personal_data_suspected" {
		t.Fatalf("%d alerts", len(cp.alerts))
	}
	for _, secret := range []string{"Meyer", "Gartenweg", "1985"} {
		if text := strings.Join(append(cp.alerts[0].Mitigations, cp.alerts[0].Title, cp.alerts[0].Description), " "); strings.Contains(text, secret) {
			t.Errorf("the alert holds %q", secret)
		}
	}
}

func TestPersonalDataActions(t *testing.T) {
	for action, want := range map[string]string{"observe": "allow", "off": "allow", "block": "block"} {
		m := &questionModel{answers: map[string]string{"names": annFound}}
		f, cp := connected(t, m, personal(map[string]any{"person_name": action, "street_address": "off", "birth_date": "off"}, nil))
		if got := ask(t, f, prompts(aboutAnn)); got.Verdict != want || len(got.Texts) != 0 || !got.Complete {
			t.Errorf("%s: %+v", action, got)
		}
		if action == "off" {
			eventually(t, "the answer", func() bool { return f.CheckStatus()["model_answers"] == uint64(1) })
			time.Sleep(20 * time.Millisecond)
			if cp.count() != 0 {
				t.Errorf("%d alerts", cp.count())
			}
			continue
		}
		eventually(t, action, func() bool { return cp.hasAlertType("llm_personal_data_suspected") })
	}
	// Without an answer nothing is masked, and the reply says so.
	m := &questionModel{answers: map[string]string{"names": "I cannot help with that."}}
	f, _ := connected(t, m, personal(map[string]any{"person_name": "mask"}, map[string]any{"if_no_answer": "allow"}))
	if got := ask(t, f, prompts(aboutAnn)); got.Verdict != "allow" || got.Complete || got.Unchecked != uncheckedModel || len(got.Texts) != 0 {
		t.Errorf("no answer: %+v", got)
	}
	// An answer is changed only when it waits for the model.
	m = &questionModel{answers: map[string]string{"names": annFound}}
	f, _ = connected(t, m, personal(map[string]any{"person_name": "mask"}, map[string]any{"wait_for_answers": true}))
	if got := ask(t, f, CheckRequest{Direction: "answer", Text: "It was Ann Meyer."}); len(got.Texts) != 1 || got.Texts[0] != "It was [NAME_1]." {
		t.Errorf("an answer: %+v", got)
	}
}

func TestPiecesOfTheModelAreNotTrusted(t *testing.T) {
	f, _ := connected(t, &questionModel{}, personal(nil, nil))
	const text = "Anna met Ann in\nParis. Call [NAME_3] or 12 Mill\nLane, born 3 May 1970. 田中太郎さん"
	for piece, want := range map[string]string{"Ann": "9 12", "Anna": "0 4", "Bob": "", "": "", "An": "", "[NAME_3]": "", "田中太郎": "71 83", "met Ann in Paris": "5 21", "A 1": "", ".*": ""} {
		got := strings.TrimPrefix(placesText(f.locate(text, []aiengine.PersonalPiece{{Kind: aiengine.PersonName, Text: piece}})), "person_name ")
		if got != want {
			t.Errorf("%q: %q", piece, got)
		}
	}
	for piece, want := range map[aiengine.PersonalPiece]bool{
		{Kind: aiengine.StreetAddress, Text: "12 Mill Lane"}: true, {Kind: aiengine.StreetAddress, Text: "Paris"}: false,
		{Kind: aiengine.BirthDate, Text: "3 May 1970"}: true, {Kind: aiengine.BirthDate, Text: "May"}: false, {Kind: "password", Text: "Anna"}: false,
	} {
		if got := f.locate(text, []aiengine.PersonalPiece{piece}); (len(got) == 1) != want {
			t.Errorf("%+v: %v", piece, got)
		}
	}
	if got := f.locate(strings.Repeat("Ann ", 5000), []aiengine.PersonalPiece{{Kind: aiengine.PersonName, Text: "Ann"}}); len(got) != personalPlaces {
		t.Errorf("%d places", len(got))
	}
}

func TestDatesStayInTheQuestion(t *testing.T) {
	for text, want := range map[string]string{
		"born 12.03.1985, phone 030 1234567":    "born 12.03.1985, phone [number]",
		"born 1985-03-12":                       "born 1985-03-12",
		"account 12-03-85 12345678":             "account [number]",
		"card 4111 1111 11-11-19 11":            "card [number]",
		"version 45.67.89 and mail a@b.example": "version 45.67.89 and mail [email]",
	} {
		if got := maskButDates(text, 1000); got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}

func TestLongTextForPersonalQuestion(t *testing.T) {
	m := &questionModel{answers: map[string]string{"names": annFound}}
	f, _ := connected(t, m, personal(map[string]any{"person_name": "mask"}, nil))
	for size, whole := range map[int]bool{100: true, 1000: false} {
		got := ask(t, f, prompts(strings.Repeat("An ordinary line of a letter.\n", size)+"Ann Meyer"))
		if got.Complete != whole {
			t.Errorf("%d lines: %+v", size, got)
		}
		if whole && (len(got.Texts) != 1 || !strings.HasSuffix(got.Texts[0], "[NAME_1]")) {
			t.Errorf("%d lines: not masked", size)
		}
	}
}
