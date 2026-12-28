package apifortress

import (
	"encoding/json"
	"github.com/1sec-project/1sec/internal/core"
	"net/http"
	"strings"
	"testing"
)

func TestReportedResponseHeaders(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers any
		state   core.InputState
		warning bool
	}{
		{"lines", "Strict-Transport-Security: max-age=3600\r\nX-Frame-Options: SAMEORIGIN\r\n", core.InputReported, false},
		{"map", map[string]string{"X-Note": "strict-transport-security x-frame-options"}, core.InputReported, true},
		{"list", map[string]any{"X-Content-Type-Options": []any{"nosniff"}, "X-Frame-Options": "DENY"}, core.InputReported, false},
		{"go", http.Header{"X-Frame-Options": {"DENY"}, "Strict-Transport-Security": {"max-age=60"}}, core.InputReported, false},
		{"cors", map[string]any{"Access-Control-Allow-Origin": "*", "access-control-allow-credentials": []string{"true"}, "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}, core.InputReported, true},
		{"incomplete", "X-Frame-Options: DENY", core.InputTruncated, false},
		{"malformed", map[string]any{"X-Note": false}, core.InputInconsistent, false},
		{"empty", map[string]any{}, core.InputMissing, false},
		{"missing", nil, core.InputMissing, false},
		{"limit", strings.Repeat("a", core.LongText+1), core.InputTruncated, false},
		{"count", strings.Repeat("X-Day: Thursday\n", 513), core.InputTruncated, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newCapPipeline()
			f := startedFortress(t, cp.AlertPipeline)
			defer f.Stop()
			e := core.NewSecurityEvent("demo", "http_response", core.SeverityInfo, "")
			e.ObservationOnly = true
			e.Details["status_code"] = 200
			e.Details["response_headers"] = tc.headers
			e.Details["response_headers_truncated"] = tc.name == "incomplete"
			if err := f.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			s := f.Evidence()["response_header_inputs"].(core.InputSummary)
			if s.Samples != 1 || s.Last != tc.state || cp.hasAlertType("security_misconfiguration") != tc.warning {
				t.Fatal(s, cp.alertCount())
			}
			data, _ := json.Marshal(f.Evidence())
			if strings.Contains(string(data), "Thursday") {
				t.Fatal("raw evidence disclosed")
			}
		})
	}
}
