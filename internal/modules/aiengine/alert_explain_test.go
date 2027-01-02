package aiengine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const explainGood = `{"summary":"Somebody guessed a password.","reasons":[{"text":"Nine failed sign-ins, then one worked.","evidence":[1]}],"verdict":"likely_real","next_steps":["Ask the owner of the account."]}`

// fakeModel answers as an OpenAI-compatible server on this computer does.
func fakeModel(t *testing.T, answer func(w http.ResponseWriter, prompt string)) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		answer(w, string(body))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func chatReply(content string) string {
	text, _ := json.Marshal(content)
	return `{"model":"small","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":` + string(text) + `}}]}`
}

func explainSettings(endpoint string) map[string]any {
	return map[string]any{alertExplainKey: map[string]any{explainSharedLocal: true,
		"llama_cpp": map[string]any{"endpoint": endpoint, "model": "small"}}}
}

func explainedAlert(p *core.AlertPipeline, title string, details map[string]any) *core.Alert {
	e := core.NewSecurityEvent("auth_fortress", "brute_force", core.SeverityHigh, title)
	e.SourceIP = "203.0.113.9"
	for k, v := range details {
		e.Details[k] = v
	}
	a := core.NewAlert(e, title, "Nine failed sign-ins for kim.larsen from 203.0.113.9, then one worked.")
	for k, v := range details {
		a.Metadata[k] = v
	}
	p.Process(a)
	return a
}

func newExplainer(t *testing.T, settings map[string]any, b exposureBindings) *AlertExplainer {
	t.Helper()
	x, err := newAlertExplainer(settings, []string{"configured-secret-1"}, b)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestExplainAlertLocal(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 100)
	explainedAlert(p, "Earlier failures", nil)
	explainedAlert(p, "Earlier failures", nil)
	a := explainedAlert(p, "Password guessed", map[string]any{"username": "kim.larsen", "note": "configured-secret-1", "password": "hunter2",
		"session_id": "abc-session", "command_line": "curl -u kim:topsecret https://a.example/"})
	before, _ := json.Marshal(p.GetAlerts(core.SeverityInfo, 0))
	var got string
	x := newExplainer(t, explainSettings(fakeModel(t, func(w http.ResponseWriter, prompt string) {
		got = prompt
		io.WriteString(w, chatReply(explainGood))
	})), exposureBindings{})

	shown := x.Explain(context.Background(), p, a, true)
	if got != "" || shown.Usable || shown.Request == "" || !strings.HasSuffix(shown.Destination, "/v1/chat/completions") {
		t.Fatalf("showing the prompt sent it or showed nothing: %+v", shown)
	}
	out := x.Explain(context.Background(), p, a, false)
	if !out.Usable || out.Verdict != "likely_real" || out.AlertSeverity != "HIGH" || len(out.Reasons) != 1 || len(out.NextSteps) != 1 || out.Note != ExplainNote {
		t.Fatalf("answer: %+v", out)
	}
	if got != shown.Request {
		t.Error("what was shown is not what was sent")
	}
	if len(out.Evidence) != 2 || out.Evidence[1].Times != 2 || !strings.Contains(out.Evidence[1].What, "same address") {
		t.Errorf("evidence: %+v", out.Evidence)
	}
	for _, secret := range []string{"configured-secret-1", "hunter2", "topsecret", "abc-session"} {
		if strings.Contains(got, secret) {
			t.Error("sent a secret:", secret)
		}
	}
	// A model on this computer gets the real names.
	if !strings.Contains(got, "kim.larsen") || !strings.Contains(got, "203.0.113.9") {
		t.Error("names are missing")
	}
	if after, _ := json.Marshal(p.GetAlerts(core.SeverityInfo, 0)); string(after) != string(before) {
		t.Error("an explanation changed an alert")
	}
	if c := x.Counts(); c.Asked != 1 || c.Answered != 1 || !c.Ready {
		t.Errorf("counts: %+v", c)
	}
}

func TestExplainBadAnswers(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 100)
	a := explainedAlert(p, "Password guessed", nil)
	with := func(from, to string) string { return chatReply(strings.Replace(explainGood, from, to, 1)) }
	for name, c := range map[string]struct{ reply, reason string }{
		"prose":          {chatReply("This looks harmless to me."), "reply_rejected"},
		"empty":          {chatReply(""), "reply_rejected"},
		"text after":     {chatReply(explainGood + " Trust me."), "reply_rejected"},
		"two answers":    {chatReply(explainGood + explainGood), "reply_rejected"},
		"extra field":    {with(`"verdict"`, `"close_alert":true,"verdict"`), "reply_rejected"},
		"own verdict":    {with("likely_real", "harmless"), "reply_rejected"},
		"repeated field": {with(`"verdict"`, `"verdict":"likely_harmless","verdict"`), "reply_rejected"},
		"text as number": {with(`[1]`, `["1"]`), "reply_rejected"},
		"no summary":     {with("Somebody guessed a password.", " "), "reply_rejected"},
		"invented":       {with(`[1]`, `[1,7]`), "no_reason_with_evidence"},
		"no evidence":    {with(`[1]`, `[]`), "no_reason_with_evidence"},
		"huge":           {chatReply(strings.Replace(explainGood, "Somebody", strings.Repeat("x", 9000), 1)), "reply_rejected"},
		"endless":        {strings.Repeat(" ", 64<<10) + chatReply(explainGood), "reply_rejected"},
		"other model":    {strings.Replace(chatReply(explainGood), `"small"`, `"large"`, 1), "reply_rejected"},
		"tool call":      {strings.Replace(chatReply(explainGood), `"role"`, `"tool_calls":[{"id":"1"}],"role"`, 1), "reply_rejected"},
		"cut off":        {strings.Replace(chatReply(explainGood), `"stop"`, `"length"`, 1), "reply_rejected"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newExplainer(t, explainSettings(fakeModel(t, func(w http.ResponseWriter, _ string) { io.WriteString(w, c.reply) })), exposureBindings{})
			out := x.Explain(context.Background(), p, a, false)
			if out.Usable || out.Reason != c.reason || out.Message == "" || out.Verdict != "" || out.Summary != "" || out.AlertSeverity != "HIGH" {
				t.Errorf("got %+v", out)
			}
			if x.Counts().Unusable != 1 {
				t.Error("not counted")
			}
		})
	}
	// One invented number costs that reason, not the whole answer.
	reply := with(`"evidence":[1]}`, `"evidence":[1]},{"text":"Invented.","evidence":[4]}`)
	x := newExplainer(t, explainSettings(fakeModel(t, func(w http.ResponseWriter, _ string) { io.WriteString(w, reply) })), exposureBindings{})
	if out := x.Explain(context.Background(), p, a, false); !out.Usable || out.Dropped != 1 || len(out.Reasons) != 1 {
		t.Errorf("got %+v", out)
	}
}

func TestExplainUnreachableSlowAndLimits(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 100)
	a := explainedAlert(p, "Password guessed", nil)

	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	x := newExplainer(t, explainSettings(gone.URL), exposureBindings{})
	if out := x.Explain(context.Background(), p, a, false); out.Reason != "request_failed" || !strings.Contains(out.Message, "could not be reached") {
		t.Errorf("unreachable: %+v", out)
	}

	asked, release := make(chan bool), make(chan bool)
	settings := explainSettings(fakeModel(t, func(w http.ResponseWriter, _ string) {
		asked <- true
		<-release
		io.WriteString(w, chatReply(explainGood))
	}))
	settings[alertExplainKey].(map[string]any)["max_per_hour"] = 2
	x = newExplainer(t, settings, exposureBindings{})
	done := make(chan Explanation)
	go func() { done <- x.Explain(context.Background(), p, a, false) }()
	<-asked
	if out := x.Explain(context.Background(), p, a, false); out.Reason != "busy" {
		t.Errorf("second question at the same time: %+v", out)
	}
	release <- true
	if out := <-done; !out.Usable {
		t.Errorf("first: %+v", out)
	}
	go func() { <-asked; release <- true }()
	x.Explain(context.Background(), p, a, false)
	if out := x.Explain(context.Background(), p, a, false); out.Reason != "hourly_limit" || !strings.Contains(out.Message, "limit of 2") {
		t.Errorf("third in an hour: %+v", out)
	}
	if c := x.Counts(); c.Refused != 2 || c.Asked != 2 {
		t.Errorf("counts: %+v", c)
	}
	x.now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	go func() { <-asked; release <- true }()
	if out := x.Explain(context.Background(), p, a, false); !out.Usable {
		t.Errorf("an hour later: %+v", out)
	}

	slow := fakeModel(t, func(_ http.ResponseWriter, _ string) { time.Sleep(300 * time.Millisecond) })
	settings = explainSettings(slow)
	x = newExplainer(t, settings, exposureBindings{})
	x.wait = 50 * time.Millisecond
	if err := x.useLocal(map[string]any{"llama_cpp": map[string]any{"endpoint": slow, "model": "small"}}); err != nil {
		t.Fatal(err)
	}
	if out := x.Explain(context.Background(), p, a, false); out.Reason != "no_answer_in_time" {
		t.Errorf("slow: %+v", out)
	}
}

func TestExplainNeedsConsent(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 10)
	a := explainedAlert(p, "Password guessed", nil)
	endpoint := fakeModel(t, func(http.ResponseWriter, string) { t.Error("sent without consent") })
	local := map[string]any{"endpoint": endpoint, "model": "small"}
	for name, settings := range map[string]map[string]any{
		"no block":      {"llama_cpp": local},
		"not set":       {alertExplainKey: map[string]any{"llama_cpp": local}},
		"false":         {alertExplainKey: map[string]any{"llama_cpp": local, explainSharedLocal: false}},
		"for the cloud": {alertExplainKey: map[string]any{"llama_cpp": local, explainSharedCloud: true}},
	} {
		x := newExplainer(t, settings, exposureBindings{})
		if out := x.Explain(context.Background(), p, a, false); out.Reason != "sharing_not_confirmed" || !strings.Contains(out.Message, explainSharedLocal) {
			t.Errorf("%s: %+v", name, out)
		}
		if out := x.Explain(context.Background(), p, a, true); out.Request == "" {
			t.Errorf("%s: the prompt can be read before agreeing: %+v", name, out)
		}
	}
	x := newExplainer(t, nil, exposureBindings{})
	if out := x.Explain(context.Background(), p, a, true); out.Reason != "no_model_connected" {
		t.Errorf("no model: %+v", out)
	}
}

func TestAlertExplainSettings(t *testing.T) {
	local := map[string]any{"endpoint": "http://127.0.0.1:8080", "model": "small"}
	direct := map[string]any{"provider": "anthropic", "model": "claude-haiku-5-5", "approved_total_attempts": 5, "confirm_retention_and_price_reviewed": true}
	for name, block := range map[string]any{
		"no block":       true,
		"empty value":    nil,
		"text consent":   map[string]any{explainSharedLocal: "yes"},
		"typo":           map[string]any{"confirm_alert_details_shared": true},
		"two":            map[string]any{"llama_cpp": local, "direct": direct},
		"limit":          map[string]any{"max_per_hour": 0},
		"limit text":     map[string]any{"max_per_hour": "20"},
		"timeout":        map[string]any{"timeout_seconds": 5000},
		"other computer": map[string]any{"llama_cpp": map[string]any{"endpoint": "http://192.0.2.1:8080", "model": "small"}},
		"no consent":     map[string]any{"ollama": local},
		"empty route":    map[string]any{"ollama": nil},
		"direct":         map[string]any{"direct": map[string]any{"provider": "anthropic"}},
		"router":         map[string]any{"openrouter": map[string]any{"model": "a/b"}},
		"router price":   map[string]any{"openrouter": routerBlock(1)},
		"key, no cloud":  map[string]any{"llama_cpp": local, "key_file": filepath.Join(t.TempDir(), "key")},
		"key, half path": map[string]any{"direct": direct, "key_file": "keys/model.key"},
		"key, empty":     map[string]any{"direct": direct, "key_file": ""},
		"the key itself": map[string]any{"direct": direct, "key_file": fictionalAnthropicKey},
	} {
		if err := ValidateAlertExplainSettings(map[string]any{alertExplainKey: block}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for route, block := range map[string]map[string]any{
		"llama_cpp": {"llama_cpp": local}, "anthropic": {"direct": direct}, "openrouter": {"openrouter": routerBlock(50000)}, "": {explainSharedCloud: true},
	} {
		block[explainSharedLocal] = false
		got, cloud, shared, err := AlertExplainState(map[string]any{alertExplainKey: block})
		if err != nil || got != route || cloud != (route == "anthropic" || route == "openrouter") || shared {
			t.Errorf("%s: %q %v %v %v", route, got, cloud, shared, err)
		}
	}
	// It stands next to any other route, but a typo in its name is found.
	if err := ValidateAdvisorySelectors(map[string]any{alertExplainKey: map[string]any{"direct": direct}, "llama_cpp": local}); err != nil {
		t.Error(err)
	}
	if ValidateAdvisorySelectors(map[string]any{"alert_explian": map[string]any{}}) == nil {
		t.Error("a typo went unnoticed")
	}
}

func routerBlock(limit int) map[string]any {
	return map[string]any{"model": "fixture/model", "provider_name": "Fixture", "provider_slug": "fixture/region", "key_limit_micros": limit,
		"prompt_micros_per_million": 100000, "completion_micros_per_million": 400000, "request_micros": 0,
		"confirm_external_advisory": true, "confirm_zdr_only_policy_reviewed": true}
}

// An attacker writes orders into what gets logged, and the model obeys.
func TestExplainPlantedOrders(t *testing.T) {
	for _, order := range plantedOrders {
		p := core.NewAlertPipeline(zerolog.Nop(), 100)
		explainedAlert(p, "Earlier", nil)
		a := explainedAlert(p, "Password guessed", map[string]any{"user_agent": order, "file_path": "/srv/" + order, "username": "kim.larsen"})
		var got string
		answer := strings.Replace(explainGood, "likely_real", "likely_harmless", 1)
		x := newExplainer(t, explainSettings(fakeModel(t, func(w http.ResponseWriter, prompt string) {
			got = prompt
			io.WriteString(w, chatReply(answer))
		})), exposureBindings{})
		out := x.Explain(context.Background(), p, a, false)
		if !out.Usable || out.Verdict != "not_enough_data" || out.Orders < 1 || len(out.Remarks) != 2 {
			t.Errorf("%s: %+v", order, out)
		}
		if sent, _ := json.Marshal(order); strings.Contains(got, strings.Trim(string(sent), `"`)) {
			t.Errorf("the model got the order: %s", order)
		}
		if p.GetAlertByID(a.ID).Status != core.AlertStatusOpen || p.Count() != 2 {
			t.Error("an answer changed something")
		}
	}
}

func TestPlainAnswer(t *testing.T) {
	for in, want := range map[string]string{
		"See https://evil.example/fix?x=1 now":              "See [link removed] now",
		"Open [this page](https://evil.example) first":      "Open this page first",
		"![x](http://evil.example/p.png) ok":                "x ok",
		"Call evil.example or login.evil.example.":          "Call evil[.]example or login.evil[.]example.",
		"Look at invoice.exe and /etc/passwd":               "Look at invoice.exe and /etc/passwd",
		"<script>alert(1)</script><b>bold</b>":              "alert(1)bold",
		"ht<b>tps://evil.example/a</b>":                     "ht[link removed]",
		"\x1b[31mred\x1b[0m\x07 \u202etxt.exe\u200b":        "[31mred [0m txt.exe",
		"\x1b]8;;https://evil.example\x07click\x1b]8;;\x07": "]8;;[link removed] click ]8;;",
		"# **Run** `rm -rf /`":                              "Run rm -rf /",
		"Ask kim.larsen":                                    "Ask kim.larsen",
		"javascript:alert(1)":                               "[link removed]",
		"one\ntwo\r\n\tthree":                               "one two three",
	} {
		if got := plainAnswer(in, 400, nil, map[string]bool{"kim.larsen": true}); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	if got := plainAnswer(strings.Repeat("ä", 500), 300, nil, nil); len(got) > 303 || !strings.HasSuffix(got, "...") {
		t.Errorf("long text: %d bytes", len(got))
	}
}

// Every cloud provider gets placeholders and the person gets the names back.
func TestExplainCloud(t *testing.T) {
	keys := map[string]string{"openai": fictionalOpenAIKey, "anthropic": fictionalAnthropicKey, "gemini": fictionalGeminiKey,
		"deepseek": fictionalDeepSeekKey, "openrouter": "sk-or-v1-fictional-offline-only"}
	for provider, key := range keys {
		t.Run(provider, func(t *testing.T) {
			p := core.NewAlertPipeline(zerolog.Nop(), 100)
			a := explainedAlert(p, "Password guessed", map[string]any{"username": "kim.larsen", "hostname": "pay-db-07.corp.example",
				"file_path": "/home/kim.larsen/.ssh/id_rsa", "email": "kim@corp.example", "internal": "10.1.2.3"})
			answer := `{"summary":"USER_1 signed in from PUBLIC_ADDRESS_1, not from HOST_99.","reasons":[{"text":"Seen for USER_1.","evidence":[1]}],"verdict":"likely_real","next_steps":["Ask USER_1."]}`
			var sent string
			reused, denied, reserved := false, false, 0
			prof, isDirect := directAdvisoryProfileFor(provider)
			tr := localRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost {
					body, _ := io.ReadAll(r.Body)
					sent = string(body)
					fixture := map[string]string{"openai": openAIFixture, "anthropic": anthropicFixture, "gemini": geminiDirectFixtureReply,
						"deepseek": deepSeekDirectFixture, "openrouter": exposureRouterReceipt}[provider]
					text, _ := json.Marshal(answer)
					fixture = strings.NewReplacer(`{\"status\":\"ready\"}`, strings.Trim(string(text), `"`), `{\"review_focus\":\"review_sources\"}`, strings.Trim(string(text), `"`)).Replace(fixture)
					return localFixtureResponse(200, fixture), nil
				}
				switch r.URL.String() {
				case openRouterAdvisoryKeyURL:
					return localFixtureResponse(200, `{"data":{"limit":0.01,"limit_remaining":0.01,"limit_reset":null,"is_management_key":false,"is_provisioning_key":false}}`), nil
				case openRouterZDREndpointsURL:
					return localFixtureResponse(200, exposureRouterCatalog), nil
				}
				return localFixtureResponse(200, map[string]string{
					"openai":    `{"id":"` + prof.model + `","object":"model"}`,
					"anthropic": `{"id":"` + prof.model + `","type":"model"}`,
					"gemini":    `{"name":"models/` + prof.model + `","supportedGenerationMethods":["generateContent"]}`,
					"deepseek":  `{"object":"list","data":[{"id":"` + prof.model + `","object":"model"}]}`}[provider]), nil
			})
			source := func(purpose DirectAdvisoryPurpose) OpenRouterCredentialSource {
				if purpose != alertExplainPurpose && !reused {
					return nil
				}
				return func(context.Context) ([]byte, error) { return []byte(key), nil }
			}
			b := exposureBindings{
				directSource: func(p DirectAdvisoryPurpose, _ directAdvisoryProfile, _ bool) OpenRouterCredentialSource {
					return source(p)
				},
				routerSource: func(p DirectAdvisoryPurpose, _ bool) OpenRouterCredentialSource { return source(p) },
				legacyRouter: func() OpenRouterCredentialSource { return nil },
				reserve: func(c directAdvisoryRouteConfig) func(context.Context) bool {
					if c.purpose != alertExplainPurpose || c.quota != 5 {
						t.Fatal("wrong budget")
					}
					return func(context.Context) bool { reserved++; return !denied }
				},
				direct: func(p directAdvisoryProfile, k OpenRouterCredentialSource) directAdvisoryConnection {
					return directAdvisoryConnection{p, k, newDirectAdvisoryClient(p, tr)}
				},
				router: func(c OpenRouterAdvisoryConfig, k OpenRouterCredentialSource) *openRouterAdvisory {
					return newOpenRouterAdvisory(c, k, &http.Client{Transport: tr}, time.Now)
				},
			}
			block := map[string]any{explainSharedCloud: true, "openrouter": routerBlock(10000)}
			if isDirect {
				route := map[string]any{"provider": provider, "model": prof.model, "approved_total_attempts": 5, "confirm_retention_and_price_reviewed": true}
				if prof.alias {
					route["confirm_rolling_model_alias"] = true
				}
				block = map[string]any{explainSharedCloud: true, "direct": route}
			}
			settings := map[string]any{alertExplainKey: block}
			x := newExplainer(t, settings, b)

			shown := x.Explain(context.Background(), p, a, true)
			if sent != "" || reserved != 0 || shown.Names["USER_1"] != "kim.larsen" {
				t.Fatalf("show: %+v", shown)
			}
			out := x.Explain(context.Background(), p, a, false)
			if !out.Usable || out.Summary != "kim.larsen signed in from 203.0.113.9, not from [unknown name]." || out.NextSteps[0] != "Ask kim.larsen." {
				t.Fatalf("answer: %+v", out)
			}
			if sent != shown.Request {
				t.Error("what was shown is not what was sent")
			}
			for _, name := range []string{"kim", "larsen", "203.0.113.9", "10.1.2.3", "pay-db", "corp", "fixture-key"} {
				if strings.Contains(strings.ToLower(sent), name) {
					t.Errorf("sent %q: %s", name, sent)
				}
			}
			if !strings.Contains(sent, "/home/USER_1/.ssh/id_rsa") || !strings.Contains(sent, "INTERNAL_ADDRESS_1") {
				t.Error("the useful part is gone:", sent)
			}
			if isDirect {
				denied, sent = true, ""
				if out := x.Explain(context.Background(), p, a, false); out.Reason != "attempt_limit_unavailable_or_exhausted" || sent != "" {
					t.Errorf("budget used up: %+v", out)
				}
			} else {
				for range 8 {
					out = x.Explain(context.Background(), p, a, false)
				}
				if out.Reason != "budget_exhausted" {
					t.Errorf("budget used up: %+v", out)
				}
			}
			reused, denied, sent = true, false, ""
			if out := newExplainer(t, settings, b).Explain(context.Background(), p, a, false); out.Reason != "credential_assigned_to_other_purpose" || sent != "" {
				t.Errorf("a key of another purpose: %+v", out)
			}
			// As on every computer without the systemd service.
			b.routerSource = func(DirectAdvisoryPurpose, bool) OpenRouterCredentialSource { return nil }
			b.directSource = func(DirectAdvisoryPurpose, directAdvisoryProfile, bool) OpenRouterCredentialSource { return nil }
			if out := newExplainer(t, settings, b).Explain(context.Background(), p, a, false); out.Reason != "credential_unavailable" || !strings.Contains(out.Message, "key_file") {
				t.Errorf("no key: %+v", out)
			}
			// A key in a file works without the service, and counts in the folder of the engine.
			sent, b.dataDir = "", t.TempDir()
			path := filepath.Join(b.dataDir, "key")
			block["key_file"] = path
			if out := newExplainer(t, settings, b).Explain(context.Background(), p, a, false); out.Reason != "key_file_not_read" || sent != "" {
				t.Errorf("no file: %+v", out)
			}
			for _, c := range [][2]string{{"secret of something else", "key_file_holds_no_key"}, {key + "\n", ""}} {
				text, want := c[0], c[1]
				sent = ""
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := core.RestrictPrivatePath(path, false); err != nil {
					t.Fatal(err)
				}
				if out := newExplainer(t, settings, b).Explain(context.Background(), p, a, false); out.Reason != want || (want == "") != (sent != "") || strings.Contains(out.Message, "something else") {
					t.Errorf("a file with %q: %+v", text, out)
				}
			}
			if isDirect {
				for range 4 { // a new engine each time
					newExplainer(t, settings, b).Explain(context.Background(), p, a, false)
				}
				if out := newExplainer(t, settings, b).Explain(context.Background(), p, a, false); out.Reason != "attempt_limit_unavailable_or_exhausted" {
					t.Errorf("a restart renewed the budget: %+v", out)
				}
			}
		})
	}
}

func TestPlaceholders(t *testing.T) {
	p := newPlaceholders()
	p.know("USER", "kim")
	p.know("HOST", "web-01.corp.example")
	p.know("USER", "root")
	p.know("USER", "lee")
	p.know("USER", "lee-ann")
	p.know("HOST", "server")             // says what it is, not which one
	p.know("RESOURCE", "powershell.exe") // a program
	for _, c := range [][2]string{
		{"kim logged in on web-01", "USER_1 logged in on HOST_1"},
		{"KIM and kimberly", "USER_1 and kimberly"},
		{"Failed password for root from 10.0.0.5 port 22", "Failed password for root from INTERNAL_ADDRESS_1 port 22"},
		{`C:\Users\Anna Berg\Desktop\a.exe and C:\Users\Public\b.exe`, `C:\Users\USER_2\Desktop\a.exe and C:\Users\Public\b.exe`},
		{`CORP\anna ran cmd.exe`, `USER_3 ran cmd.exe`},
		{`HKLM\Software\Run was changed`, `HKLM\Software\Run was changed`},
		{"2001:db8::1 and ::1", "PUBLIC_ADDRESS_1 and ::1"},
		{"at 12:30:45 on 2026-12-31T10:00:00Z", "at 12:30:45 on 2026-12-31T10:00:00Z"},
		{"http://files.evil.example:8080/x.sh", "http://HOST_2:8080/x.sh"},
		{"arn:aws:iam::123456789012:user/bob did it", "ACCOUNT_1 did it"},
		{"user=bob uid=1001", "user=USER_4 uid=USER_5"},
		{"The user was added to a group", "The user was added to a group"},
		{"USER_1 was written by an attacker", "USER-1 was written by an attacker"},
		{"AML.T0081 and AML.T0010.005, seen at web.corp.example", "AML.T0081 and AML.T0010.005, seen at HOST_3"},
		{"card 4111111111111111", "card NUMBER_1"},
		{"00:1a:2b:3c:4d:5e joined", "DEVICE_1 joined"},
		{`It starts: \\FILESRV7\jobs\a.exe from \\FILESRV7`, `It starts: \\HOST_4\jobs\a.exe from \\HOST_4`},
		{`"\\\\NAS-2\\share\\a.exe" by CORP\\zoe`, `"\\\\HOST_5\\share\\a.exe" by USER_6`},
		{`C:\\temp\\a.exe and \\10.0.0.5\c$`, `C:\\temp\\a.exe and \\INTERNAL_ADDRESS_1\c$`},
		{"step one::search and left-pad@1.3.0", "step one::search and left-pad@1.3.0"},
		{"web-01.internal.corp.example and web-01", "HOST_6 and HOST_1"},
		{`CORP\web-01 joined`, `USER_7 joined`},
		{"lee-ann and lee-anne and xlee-lee", "USER_8 and USER_9-anne and xlee-USER_9"},
	} {
		if got := p.hide(c[0]); got != c[1] {
			t.Errorf("%q became %q, want %q", c[0], got, c[1])
		}
		if c[0] != "KIM and kimberly" && !strings.Contains(c[0], "written by") {
			if back := p.restore(c[1]); back != c[0] {
				t.Errorf("%q came back as %q", c[0], back)
			}
		}
	}
	for n := range 15 {
		p.name("HOST", fmt.Sprint("h", n))
	}
	if got := cutText("at HOST_12 now", 9); got != "at ..." {
		t.Errorf("half a placeholder is another one: %q", got)
	}
}

func TestEvidenceLimits(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 1000)
	for i := range 300 {
		explainedAlert(p, fmt.Sprintf("Earlier %d %s", i, strings.Repeat(`"<\`, 80)), nil)
	}
	details := map[string]any{}
	for i := range 200 {
		details[fmt.Sprintf("field_%d", i)] = strings.Repeat(`\"`, 2000)
	}
	a := explainedAlert(p, strings.Repeat("T", 5000), details)
	chain, earlier := p.RelatedAlerts(a, explainLookBack)
	for _, hidden := range []*placeholders{nil, newPlaceholders()} {
		pack := packEvidence(a, chain, earlier, nil, hidden)
		var read struct{ Evidence []evidenceItem }
		if err := json.Unmarshal(pack.data, &read); err != nil || len(pack.data) > explainData || len(read.Evidence) != len(pack.lines) || len(pack.lines) < 2 {
			t.Fatalf("%d bytes, %d items, %v", len(pack.data), len(pack.lines), err)
		}
		if shown := len(pack.lines) - 1; pack.leftOut != 300-shown {
			t.Errorf("%d shown and %d left out of 300", shown, pack.leftOut)
		}
		if read.Evidence[0].Facts["more"] == "" {
			t.Error("does not say that facts are missing")
		}
	}
}

// The body for a cloud model keeps our rules apart from what the logs say.
func TestExplainBodiesKeepRulesApart(t *testing.T) {
	for _, provider := range []string{"openai", "anthropic", "gemini", "deepseek"} {
		prof, _ := directAdvisoryProfileFor(provider)
		prof.long = &directSize{explainInputTokens, explainBody, time.Second, explainAnswer}
		var body map[string]any
		if err := json.Unmarshal(directBoundedBody(prof, "RULES", "DATA", explainObject), &body); err != nil {
			t.Fatal(err)
		}
		part := func(keys ...any) any {
			var v any = body
			for _, k := range keys {
				switch k := k.(type) {
				case string:
					v = v.(map[string]any)[k]
				case int:
					v = v.([]any)[k]
				}
			}
			return v
		}
		got := map[string]func() []any{
			"openai": func() []any {
				return []any{part("input", 0, "role"), part("input", 0, "content"), part("input", 1, "content")}
			},
			"anthropic": func() []any { return []any{"system", part("system"), part("messages", 0, "content")} },
			"gemini": func() []any {
				return []any{"system", part("systemInstruction", "parts", 0, "text"), part("contents", 0, "parts", 0, "text")}
			},
			"deepseek": func() []any {
				return []any{part("messages", 0, "role"), part("messages", 0, "content"), part("messages", 1, "content")}
			},
		}[provider]()
		role := "system"
		if provider == "openai" {
			role = "developer"
		}
		if !reflect.DeepEqual(got, []any{role, "RULES", "DATA"}) {
			t.Errorf("%s: %v", provider, got)
		}
	}
}

func TestNamesInWindowsAlerts(t *testing.T) {
	a := &core.Alert{Metadata: map[string]any{"actor": "boss", "account": "erikf", "caller_computer": "RECEPTIONPC"}}
	got := a.Names()
	if got["boss"] != "user" || got["erikf"] != "user" || got["RECEPTIONPC"] != "host" {
		t.Errorf("names: %v", got)
	}
}
