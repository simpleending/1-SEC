package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type acceptAll struct{}

func (acceptAll) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{}, Request: r}, nil
}

// Chat services put the secret in the address, so no log, record or settings
// reply may hold more of it than the host.
func TestWebhookAddressStaysSecret(t *testing.T) {
	const url, secret = "https://203.0.113.5/services/T0/B0/secretpart", "secretpart"
	var log lockedBuffer
	logger := zerolog.New(&log).Level(zerolog.DebugLevel)
	rule := ResponseRule{Action: ActionWebhook, Params: map[string]string{"url": url}}
	settings := enforcementConfig("", false)
	re := NewResponseEngine(logger, nil, NewAlertPipeline(zerolog.Nop(), 100), settings)
	defer re.Stop()
	retry := DefaultWebhookRetryConfig()
	retry.client = &http.Client{Transport: acceptAll{}}
	d := NewWebhookDispatcher(logger, retry)
	defer d.Stop()
	re.executors[ActionWebhook] = &WebhookExecutor{Dispatcher: d}
	a := testAlertWithIP("auth_fortress", "192.0.2.18", SeverityCritical)
	re.policies[a.Module] = &ResponsePolicy{Enabled: true, MinSeverity: SeverityInfo, MaxActionsPerMin: 10, Actions: []ResponseRule{rule}}
	re.handleAlert(a)
	var records []*ResponseRecord
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if records = re.GetRecords(10, ""); len(records) > 0 && records[0].Status == ActionStatusSuccess {
			break
		}
	}
	shown, _ := json.Marshal(records)
	if !strings.Contains(string(shown), "203.0.113.5") || strings.Contains(string(shown), secret) {
		t.Errorf("records: %s", shown)
	}
	if strings.Contains(log.String(), secret) {
		t.Errorf("log: %s", log.String())
	}
	if _, details, err := (&WebhookExecutor{}).Execute(t.Context(), a, ResponseRule{Params: map[string]string{"url": "https://127.0.0.1/" + secret}}, logger); err == nil || strings.Contains(details+err.Error(), secret) {
		t.Errorf("refused address: %q %v", details, err)
	}
	for _, bad := range []string{"https:///" + secret, "https://a b/" + secret, "%zz" + secret} {
		if err := validateWebhookURL(bad); err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: %v", bad, err)
		}
	}

	settings.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {Enabled: true, MinSeverity: "HIGH",
		Actions: []ResponseRuleYAML{{Action: "webhook", Params: map[string]string{"url": url, "template": "slack"}}}}}
	reply, _ := json.Marshal(RedactConfig(settings))
	if strings.Contains(string(reply), secret) || !strings.Contains(string(reply), "slack") {
		t.Errorf("settings: %s", reply)
	}
	lines, _ := json.Marshal(RedactLogEntries([]LogEntry{{Raw: "target " + url, Message: url}}, settings))
	if strings.Contains(string(lines), secret) {
		t.Errorf("log lines: %s", lines)
	}
}

// One sender whose clock runs ahead must not keep a counting rule quiet.
func TestClockAheadDoesNotSilenceARule(t *testing.T) {
	const rule = "title: Failed\nname: failed\nlogsource: {category: process_creation, product: linux}\ndetection:\n  s: {CommandLine|contains: shadow}\n  condition: s\n---\ntitle: Many\ncorrelation: {type: event_count, rules: [failed], timespan: 1s, condition: {gte: 3}}\n"
	for _, ahead := range []time.Duration{0, 7 * time.Hour} {
		p, alerts := customRules(t, rule)
		burst := func(ahead time.Duration) {
			for i := range 3 {
				e := processStart(fmt.Sprintf("cat /etc/shadow %d", i), "/usr/bin/cat")
				e.Timestamp = e.Timestamp.Add(ahead)
				p.rules.Check(e)
			}
		}
		burst(ahead)
		time.Sleep(1200 * time.Millisecond)
		burst(0)
		if got := len(alerts()); got != 2 {
			t.Errorf("first burst %v ahead: %d alerts, want 2", ahead, got)
		}
	}
}

func TestTenantLabels(t *testing.T) {
	for _, c := range []struct {
		tenant any
		want   string
	}{{nil, ""}, {"", ""}, {"acme", "acme"}, {42.0, "42"}, {1234567890123.0, "1234567890123"}, {"none", invalidTenant}, {" acme", invalidTenant}, {[]any{"a"}, invalidTenant}, {true, invalidTenant}} {
		if got := eventTenant(&SecurityEvent{Details: map[string]any{"tenant_id": c.tenant}}); got != c.want {
			t.Errorf("%#v: %q, want %q", c.tenant, got, c.want)
		}
	}
}
