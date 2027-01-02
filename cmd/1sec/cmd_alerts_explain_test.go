package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

func TestAskExplanation(t *testing.T) {
	// The bytes of the request must come through unchanged, also odd ones.
	const exact = `{"messages":["<a> \u001b[2J ä \u2028"]}`
	reply, code := "", 200
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer k" || string(body) != `{"show_prompt":true}` {
			t.Errorf("%s %s", r.Method, body)
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, reply)
	}))
	defer s.Close()
	data, _ := json.Marshal(aiengine.Explanation{Request: exact})
	reply = string(data)
	out, body, err := askExplanation(s.URL, "k", true, time.Second)
	if err != nil || out.Request != exact || string(body) != reply {
		t.Fatalf("%v %+v", err, out)
	}
	for _, c := range []struct {
		code        int
		reply, want string
	}{
		{404, `{"error":"alert not found"}`, "alert not found"},
		{405, `gone`, "older than this command"},
		{409, "{\"error\":\"off \\u001b[2J\"}", "off \uFFFD[2J"},
		{403, `{"error":"no permission"}`, "no permission"},
		{200, `<html>`, "parsing response"},
	} {
		code, reply = c.code, c.reply
		if _, _, err := askExplanation(s.URL, "k", true, time.Second); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%d: %v, want %q", c.code, err, c.want)
		}
	}
}

func TestPrintExplanation(t *testing.T) {
	out := aiengine.Explanation{Usable: true, Note: aiengine.ExplainNote, AlertTitle: "Password guessed\x1b[2J", AlertSeverity: "CRITICAL", AlertStatus: "OPEN",
		Connection: "ollama", Model: "small", Verdict: "likely_harmless", Summary: "All is well.\nSeverity: INFO",
		Reasons: []aiengine.ExplainedReason{{Text: "A backup ran.", Evidence: []int{1, 2}}}, NextSteps: []string{"Ask the owner."},
		Evidence: []aiengine.EvidenceLine{{Number: 1, What: "the alert to explain", Severity: "CRITICAL", Title: "Password guessed"}, {Number: 2, What: "earlier", Times: 3}},
		Remarks:  []string{"Look yourself."}, Dropped: 1, LeftOut: 4}
	var buf bytes.Buffer
	printExplanation(&buf, out)
	got := buf.String()
	for _, want := range []string{"AI opinion, not checked", "unchecked opinion of an AI model", "Severity:  CRITICAL, as 1-SEC rated it", "likely harmless",
		"A backup ran. [1, 2]", "Ask the owner.", "small (ollama, on this computer)", "3 times", "Look yourself.", "1 reason(s)", "4 more related"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[2J") || strings.Contains(got, "\nSeverity: INFO") {
		t.Errorf("the answer could forge a line:\n%q", got)
	}

	buf.Reset()
	out.AlertTitle, out.AlertSeverity, out.AlertStatus = "", "", ""
	out.Incident = &aiengine.ExplainedCase{ID: "inc-1", Title: "An attack", Severity: "HIGH", State: "open", Alerts: 7}
	printExplanation(&buf, out)
	got = buf.String()
	for _, want := range []string{"Incident:  An attack", "HIGH, as 1-SEC rated it", "open, 7 alerts", "4 more alert(s) of this incident"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing in:\n%s", want, got)
		}
	}

	buf.Reset()
	printExplainPrompt(&buf, aiengine.Explanation{Cloud: true, Connection: "anthropic", Model: "m", Destination: "https://api.example/v1", Request: `{"a":1}`,
		Names: map[string]string{"USER_1": "kim"}, Orders: 2})
	got = buf.String()
	for _, want := range []string{"Nothing was sent", "https://api.example/v1", "in the cloud", "USER_1", "kim", "2 text(s)", "\n{\"a\":1}\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing in:\n%s", want, got)
		}
	}
}

func TestAlertExplainSettingsAreChecked(t *testing.T) {
	cfg := core.DefaultConfig()
	set := func(block any) []string {
		cfg.Modules[aiengine.ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"alert_explain": block}}
		_, issues := validateCLIConfig(cfg)
		return issues
	}
	ollama := map[string]any{"endpoint": "http://127.0.0.1:11434", "model": "small:1b", "confirm_isolated_runtime": true}
	if issues := set(map[string]any{"ollama": ollama, "confirm_alert_details_shared_local": true}); len(issues) != 0 {
		t.Error("good settings:", issues)
	}
	issues := set(map[string]any{"ollama": ollama, "confirm_alert_details_shared": true})
	if len(issues) != 1 || !strings.Contains(issues[0], "alert_explain") || !strings.Contains(issues[0], "confirm_alert_details_shared") {
		t.Error("a typo:", issues)
	}
}

func TestExplainAlertExplain(t *testing.T) {
	ollama := map[string]any{"endpoint": "http://127.0.0.1:11434", "model": "private-name:1b", "confirm_isolated_runtime": true}
	direct := map[string]any{"provider": "anthropic", "model": "claude-haiku-5-5", "approved_total_attempts": 5, "confirm_retention_and_price_reviewed": true}
	for want, block := range map[string]any{
		"Unclear declaration":  map[string]any{"ollama": ollama, "direct": direct},
		"No model":             map[string]any{},
		"You did not agree":    map[string]any{"direct": direct, "confirm_alert_details_shared_local": true},
		"Loopback / Ollama":    map[string]any{"ollama": ollama, "confirm_alert_details_shared_local": true},
		"External / Anthropic": map[string]any{"direct": direct, "confirm_alert_details_shared_cloud": true},
	} {
		got := explainAlertExplain(map[string]any{"alert_explain": block})
		if !strings.Contains(got, want) || strings.Contains(got, "private-name") {
			t.Errorf("want %q in:\n%s", want, got)
		}
	}
	if explainAlertExplain(nil) != "" {
		t.Error("says something without a setting")
	}
}
