package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestAlertOutputsInStatus(t *testing.T) {
	const down, lost, fine = `{"name":"a","type":"splunk_hec","sent":3,"waiting":42,"failed":0,"dropped":0,"failing":true,"last_error":"refused"}`,
		`{"name":"b","type":"email","sent":3,"waiting":0,"failed":1,"dropped":2,"failing":false}`,
		`{"name":"c","type":"\u001b[31mx","sent":9,"waiting":1,"failed":0,"dropped":0,"failing":false,"last_error":"an old one"}`
	view := func(raw string) (string, string) {
		v := statusDelivery{AlertOutputs: json.RawMessage(raw)}.view(78)
		return strings.Join(v.details, "\n"), strings.Join(v.warnings, "\n")
	}
	details, warnings := view("[" + down + "," + lost + "," + fine + "]")
	if warnings != "alert output 1 splunk_hec: not delivering\nalert output 2 email: lost alerts" {
		t.Errorf("warnings: %q", warnings)
	}
	for _, want := range []string{"splunk_hec  not delivering   Sent 3   Waiting 42", "Failed 1   Dropped 2", "Alert output 3  ok   Sent 9"} {
		if !strings.Contains(details, want) {
			t.Errorf("missing %q in %q", want, details)
		}
	}
	if strings.ContainsRune(details, 0x1b) || strings.Contains(details, "refused") {
		t.Errorf("text of the receiver is shown: %q", details)
	}
	if details, warnings = view(`{"a":1}`); !strings.Contains(details, "unknown") || warnings == "" {
		t.Errorf("a broken reply: %q %q", details, warnings)
	}
	if details, warnings = view(""); details+warnings != "" {
		t.Errorf("an engine without outputs: %q %q", details, warnings)
	}
}

func TestOnlyBlocked(t *testing.T) {
	body, err := onlyBlocked([]byte(`{"total":3,"threats":[{"ip":"192.0.2.1","blocked":false},{"ip":"192.0.2.2","blocked":true},{"ip":"192.0.2.3"}]}`))
	if err != nil || strings.Contains(string(body), "192.0.2.1") || !strings.Contains(string(body), "192.0.2.2") || strings.Contains(string(body), "192.0.2.3") || !json.Valid(body) {
		t.Errorf("%s %v", body, err)
	}
	if body, err = onlyBlocked([]byte(`{"threats":[]}`)); err != nil || !strings.Contains(string(body), `"threats": []`) {
		t.Errorf("none: %s %v", body, err)
	}
}

func TestStartCommandNamesTheSettings(t *testing.T) {
	defer func(old string) { startCommand = old }(startCommand)
	t.Setenv("ONESEC_CONFIG", "")
	envConfig("configs/default.yaml")
	if startCommand != "1sec up" {
		t.Errorf("no file: %q", startCommand)
	}
	envConfig("my conf.yaml")
	if startCommand != `1sec up --config "my conf.yaml"` {
		t.Errorf("own file: %q", startCommand)
	}
}

// A wrong preset without policies means that 1-SEC answers no attack at all.
func TestUnknownPreset(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Enforcement = &core.EnforcementConfig{Enabled: true, Preset: "Safe"}
	if _, issues := validateCLIConfig(cfg); len(issues) != 1 || !strings.Contains(issues[0], `"Safe"`) {
		t.Errorf("no policies: %q", issues)
	}
	cfg.Enforcement.Policies = map[string]core.ResponsePolicyYAML{"auth_fortress": {Enabled: true, MinSeverity: "HIGH", Actions: []core.ResponseRuleYAML{{Action: "log_only"}}}}
	if warnings, issues := validateCLIConfig(cfg); len(issues) != 0 || len(warnings) == 0 {
		t.Errorf("own policies: %q %q", warnings, issues)
	}
}
