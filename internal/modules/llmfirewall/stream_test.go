package llmfirewall

import (
	"fmt"
	"strings"
	"testing"
)

// streamed sends every beginning of an answer, as LiteLLM does, and passes on
// what need not wait. It fails when something passed on changes later.
func streamed(t *testing.T, f *Firewall, answer string, step int) string {
	t.Helper()
	sent := ""
	letters := []rune(answer)
	for n := step; ; n += step {
		n = min(n, len(letters))
		part := string(letters[:n])
		r := ask(t, f, CheckRequest{Direction: "answer", RequestID: "stream", Text: part})
		if r.Verdict == "block" || len(r.Held) != 1 {
			t.Fatalf("%q: %+v", part, r)
		}
		text := part
		if r.Texts != nil {
			text = r.Texts[0]
		}
		if !strings.HasPrefix(text, sent) {
			t.Errorf("%q: after %q became %q after %q was passed on", answer, part, text, sent)
			return ""
		}
		if n == len(letters) {
			return text
		}
		out := []rune(text)
		if ready := string(out[:len(out)-r.Held[0]]); len(ready) > len(sent) {
			sent = ready
		}
	}
}

func TestStreamPassesOnNothingThatChanges(t *testing.T) {
	settings := chatCheck(map[string]any{"if_unchecked": "allow", "actions": map[string]any{"secrets": "mask", "personal_data": "mask"}})
	settings["sensitive_text"] = map[string]any{"kinds": map[string]any{"email": "mask", "phone": "mask"}}
	settings["own_rules"] = []any{map[string]any{"name": "a", "words": []any{"Acme", "Blue Bird", "คู่แข่ง"}, "except": []any{"Acme Street", "Old Acme"}, "action": "mask"}}
	f, _ := checker(t, settings)
	line := strings.Repeat("k9Vt4qLzB7x2Mw", 5)[:64] + "\n"
	for answer, hidden := range map[string]string{
		"Write to john.smith@shop-backend.net today.":                                                                   "john",
		"The word Acme is not the word Acmeist.":                                                                        "Acme is",
		"We live in Acme Street and like Acme a lot, not Old Acme though.":                                              "like Acme",
		"A Blue  Bird or a blue\nbird, or a blue bag.":                                                                  "Bird",
		"ราคาคู่แข่งเท่าไร":                                                                                             "คู่แข่ง",
		"password: correcthorse7battery is the one":                                                                     "correct",
		"The card is 4929 1177 3321 5562, paid.":                                                                        "4929",
		"Pay to NO93 8601 1117 947 or PL61109010140000071219812874 please.":                                             "8601",
		"Call +66 81 234 5678 or (415) 555-2671 now.":                                                                   "234",
		"The number 046 454 286 is the SIN number of Bob.":                                                              "454",
		"postgres://shop:k9-Vt4qLz@db.shop-backend.net:5432/orders is the address":                                      "k9",
		"Here: -----BEGIN RSA PRIVATE KEY-----\n" + line + line + "k9Vt4qLz==\n-----END RSA PRIVATE KEY-----\nKeep it.": "k9Vt",
		"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: a\nPrivate-Lines: 1\n" + line + "Private-MAC: " + strings.Repeat("0a1b2c3d", 8) + "\nKeep it.": "k9Vt",
		"heroku api key 12e1b6c4-2f8a-4d19-9c35-7a6b5c4d3e2f is set": "12e1b6c4",
		"datadog_api_key = 12e1b6c42f8a4d199c357a6b5c4d3e2f is set":  "12e1b6c4",
		"An ordinary answer about 12 chairs, 30 tables and 2026.":    "nothing",
	} {
		for _, step := range []int{1, 7} {
			if got := streamed(t, f, answer, step); strings.Contains(got, hidden) {
				t.Errorf("%q: %q", answer, got)
			}
		}
	}
}

// Only the end waits, so that an answer still arrives while it is written.
func TestStreamHoldsLittle(t *testing.T) {
	settings := masking(nil)
	settings["own_rules"] = []any{map[string]any{"name": "a", "words": []any{"Blue Bird"}, "action": "mask"}}
	f, _ := checker(t, settings)
	for text, want := range map[string]int{
		"Hello ": 0, "Hello there": 5, "Write to john.smith@compan": 17, "password: correcth": len("[PASSWORD_1]"), "one of the blue ": 5, "the blue bag ": 0, "价格是多少": 0,
		"Pay 4929 11": 7, "In 2026 we ": 0, strings.Repeat("a", 9000): longestHeld,
		"-----BEGIN PRIVATE KEY----- " + strings.Repeat("is how it begins. ", 1000): 0,
	} {
		if r := ask(t, f, CheckRequest{Direction: "answer", Text: text}); len(r.Held) != 1 || r.Held[0] != want {
			t.Errorf("%.40q: held %v, want %d", text, fmt.Sprint(r.Held), want)
		}
	}
}
