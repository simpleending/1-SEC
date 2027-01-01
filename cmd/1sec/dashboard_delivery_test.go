package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const deliveryExample = `{
  "version":"example","status":"running","bus_connected":true,"modules_total":0,
  "alerts_total":0,"timestamp":"2026-12-01T00:01:02Z","modules":[],
  "remote_sources":[{"kind":"okta","state":"current"},{"kind":"okta","state":"overdue"},
   {"kind":"aws_posture","state":"partial"},{"kind":"example-private","state":"current"}],
  "alert_webhooks":{"queue_depth":3,"queue_capacity":10,"waiting":4,"held":2,
   "dead_letters":6,"open_circuits":1,"delivered":18446744073709551615,
   "stored":false,"private_note":"example-private"}
}`

func TestStatusDeliveryDetails(t *testing.T) {
	status, _, err := parseStatusResponse([]byte(deliveryExample))
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	writeStatusDelivery(&text, status)
	var f monitorFrame
	if err := json.Unmarshal([]byte(deliveryExample), &f.status); err != nil {
		t.Fatal(err)
	}
	full := f.render(92, 0, monitorOptions{once: true, full: true})
	if !strings.Contains(full, text.String()) {
		t.Fatalf("different source and notification details\n%s\n%s", full, text.String())
	}
	for _, want := range []string{"Remote polls 1/4 current", "Okta  current", "Okta  overdue",
		"AWS  partial", "Other  unknown", "Queued 3", "Capacity 10", "Waiting 4", "Held 2",
		"Dead letters 6", "Open circuits 1", "HTTP 2xx 18446744073709551615",
		"Disk queue off", "Receiver action unknown"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("missing %s in %q", want, text.String())
		}
	}
	if strings.Contains(full, "example-private") {
		t.Errorf("leaked an unrecognized field or provider: %s", full)
	}
}

func TestStatusDeliveryCounterBoundaries(t *testing.T) {
	for _, tc := range []struct{ raw, want, warning string }{
		{"null", "None listed", ""},
		{"{}", "Alert webhooks unknown", "unknown"},
		{"[]", "Alert webhooks unknown", "unknown"},
		{`{"delivered":false,"stored":22}`, "Disk queue ?", "partial"},
		{`{"delivered":1.5}`, "HTTP 2xx ?", "partial"},
		{`{"delivered":18446744073709551616}`, "HTTP 2xx ?", "partial"},
		{`{"queue_depth":11,"queue_capacity":10}`, "Queued ?   Capacity ?", "partial"},
		{`{"held":-1,"waiting":9}`, "Held ?", "waiting 9"},
		{`{"open_circuits":1,"waiting":2}`, "Waiting 2", "open circuits 1"},
		{`{"held":3,"dead_letters":9}`, "Held 3", "dead letters 9"},
		{`{"queue_depth":0,"queue_capacity":4,"held":0,"dead_letters":0,"waiting":0,"delivered":0,"open_circuits":0,"stored":true}`,
			"Disk queue on", ""},
	} {
		v := statusDelivery{AlertWebhooks: json.RawMessage(tc.raw)}.view(78)
		if !strings.Contains(strings.Join(v.details, "\n"), tc.want) ||
			(tc.warning == "") != (len(v.warnings) == 0) ||
			!strings.Contains(strings.Join(v.warnings, "\n"), tc.warning) {
			t.Errorf("%s: %+v", tc.raw, v)
		}
	}
}

func TestStatusDeliveryPollStates(t *testing.T) {
	for _, state := range []string{"current", "overdue", "unknown", "partial_response", "fetch_failed", "client_refused", "token_refused", "role_missing", "rate_limited",
		"catching_up", "checkpoint_failed", "clock_behind", "partial", "stopped", "publish_failed"} {
		rows := fmt.Sprintf(`[{"kind":"okta","state":%q}]`, state)
		v := statusDelivery{RemoteSources: json.RawMessage(rows)}.view(32)
		if !strings.Contains(strings.Join(v.details, " "), strings.ReplaceAll(state, "_", " ")) ||
			(len(v.warnings) == 0) != (state == "current") {
			t.Errorf("%s: %+v", state, v)
		}
	}
	for _, rows := range []string{`[{"kind":"okta","state":"example-private"}]`,
		`[{"kind":"example-private","state":"current"}]`, `[1]`, `null`, `{}`, `["bad"]`,
		"[" + strings.Repeat("null,", 512) + "null]"} {
		v := statusDelivery{RemoteSources: json.RawMessage(rows)}.view(32)
		got := strings.Join(v.details, " ")
		if !strings.Contains(got, "unknown") || strings.Contains(got, "example-private") || len(v.warnings) != 1 {
			t.Errorf("unrecognized poll: %s", got)
		}
	}
	v := statusDelivery{RemoteSources: json.RawMessage("[]")}.view(32)
	if len(v.warnings) != 0 || !strings.Contains(strings.Join(v.details, " "), "None listed") {
		t.Errorf("empty poll list: %+v", v)
	}
	if v := (statusDelivery{}).view(32); len(v.warnings)+len(v.details) != 0 {
		t.Errorf("invented a service on an older engine: %+v", v)
	}
}

func TestStatusDeliveryShortScreens(t *testing.T) {
	_, s := handlerFixture(t)
	if err := json.Unmarshal([]byte(deliveryExample), &s.statusDelivery); err != nil {
		t.Fatal(err)
	}
	n := int64(9223372036854775807)
	s.Open.High, s.Open.Critical = &n, &n
	s.FileReaders = []byte(readerFixtureMax)
	f := monitorFrame{status: s, issues: []string{"status incomplete", "metrics connection failed", "approvals timed out"}}
	for _, w := range []int{32, 33, 58, 78, 112} {
		for h := 9; h <= 48; h++ {
			out := alertFrameText(f, w, h, monitorOptions{terminal: true})
			totals := strings.Contains(out, "9223372036854775807 high") && strings.Contains(out, "9223372036854775807 critical")
			if !strings.Contains(out, "PARTIAL") || !strings.Contains(out, "Ctrl+C") ||
				(!totals && !strings.Contains(out, "Open critical+high --once --full")) {
				t.Fatalf("%dx%d: lost higher priority rows %q", w, h, out)
			}
			if h == 48 {
				for _, want := range []string{"Handlers", "Remote polls 1/4 current", "Alert webhooks dead letters 6"} {
					if !strings.Contains(out, want) {
						t.Errorf("missing %s at %dx%d: %s", want, w, h, out)
					}
				}
			}
		}
	}
	s.AlertWebhooks = json.RawMessage(`{"queue_depth":18000000000000000000,"queue_capacity":18000000000000000000,
		"waiting":18000000000000000000,"held":18000000000000000000,"dead_letters":18000000000000000000,
		"open_circuits":18000000000000000000,"delivered":18000000000000000000,"stored":true}`)
	for w := 32; w <= 112; w++ {
		v := s.statusDelivery.view(w)
		for _, line := range append(v.details, v.warnings...) {
			if len(line) > w {
				t.Fatalf("line too wide at %d: %q", w, line)
			}
		}
		if strings.Count(strings.Join(v.details, "\n"), "18000000000000000000") != 7 {
			t.Fatalf("partial counters at %d: %v", w, v)
		}
	}
}
