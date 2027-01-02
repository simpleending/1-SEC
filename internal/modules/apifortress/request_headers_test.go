package apifortress

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func calendarHeaderSchema(t *testing.T) *apiSchema {
	t.Helper()
	schema, err := parseAPISchema([]byte(`openapi: 3.0.3
info: {title: Calendar, version: "1"}
paths:
  /calendar:
    post:
      parameters:
        - name: X-Calendar-Day
          in: header
          required: true
          schema: {type: integer, minimum: 1, maximum: 31}
        - name: X-Calendar-Slots
          in: header
          style: simple
          schema:
            type: array
            minItems: 2
            maxItems: 3
            items: {type: integer, minimum: 1, maximum: 24}
      requestBody:
        content:
          application/json:
            schema: {type: object, required: [name]}
          application/problem+json:
            schema: {type: object, required: [title]}
      responses:
        "200": {description: OK}
`))
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestOfflineCalendarHeaderShapes(t *testing.T) {
	schema := calendarHeaderSchema(t)
	for _, tt := range []struct {
		name        string
		headers     any
		wantInvalid int64
	}{
		{"line", "X-Calendar-Day: 9", 0},
		{"map", map[string]string{"X-Calendar-Day": "9"}, 0},
		{"header", http.Header{"X-Calendar-Day": {"9"}}, 0},
		{"typed", map[string][]string{"x-calendar-day": {"9"}}, 0},
		{"decoded", map[string]any{"X-calendar-Day": []any{"9"}}, 0},
		{"line range", "X-Calendar-Day: 42", 1},
		{"map range", map[string]string{"X-Calendar-Day": "42"}, 1},
		{"go range", http.Header{"X-Calendar-Day": {"42"}}, 1},
		{"json range", map[string]any{"x-calendar-day": "42"}, 1},
		{"required absent", map[string]string{"X-Note": "planner"}, 1},
		{"multiple lines", "X-Calendar-Day: 9\r\nX-Calendar-Slots: 4\r\nx-calendar-slots: 6, 7", 0},
		{"simple list", http.Header{"X-Calendar-Day": {"9"}, "X-Calendar-Slots": {"4", "6, 7"}}, 0},
		{"one slot", "X-Calendar-Day: 7\nX-Calendar-Slots: 3", 1},
		{"too many slots", map[string]any{"X-Calendar-Day": "7", "X-Calendar-Slots": []any{"1, 2", "3, 4"}}, 1},
		{"earlier slot out of range", "X-Calendar-Day: 7\nX-Calendar-Slots: 27\nX-Calendar-Slots: 3, 4", 1},
		{"array range", map[string]any{"X-Calendar-Day": "9", "x-calendar-slots": []any{"2", "26"}}, 1},
		{"duplicate scalar", "X-Calendar-Day: 7\nX-Calendar-Day: 8", 1},
		{"alias scalar", map[string]any{"X-Calendar-Day": "7", "x-calendar-day": "8"}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &Fortress{}
			f.contracts.schema = schema
			e := &core.SecurityEvent{Type: "api_request", ObservationOnly: true, Details: map[string]any{"path": "/calendar", "method": "POST", "headers": tt.headers}}
			f.enforceContracts(e)
			s := f.VerificationStats()
			if s.SchemaChecked != 1 || s.SchemaUnchecked != 0 || s.SchemaViolations != tt.wantInvalid {
				t.Fatalf("checked %d unchecked %d violations %d, want 1 0 %d", s.SchemaChecked, s.SchemaUnchecked, s.SchemaViolations, tt.wantInvalid)
			}
		})
	}
}

func TestOfflineCalendarPartialAndMedia(t *testing.T) {
	schema := calendarHeaderSchema(t)
	for _, tt := range []struct {
		name               string
		headers            any
		marker             any
		body               string
		unchecked, invalid int64
	}{
		{"no block", nil, nil, "", 1, 0},
		{"partial line", "X-Note: calendar", true, "", 1, 0},
		{"partial map", map[string]string{"X-Calendar-Day": "9"}, true, "", 1, 0},
		{"not a flag", "X-Note: planner", "something", "", 1, 0},
		{"broken line", "X-Note: December\nbroken line", nil, "", 1, 0},
		{"partial short list", "X-Calendar-Day: 9\nX-Calendar-Slots: 7", true, "", 1, 0},
		{"partial excessive list", "X-Calendar-Day: 9\nX-Calendar-Slots: 1, 2, 3, 4", true, "", 1, 1},
		{"partial invalid item", "X-Calendar-Day: 9\nX-Calendar-Slots: 29", true, "", 1, 1},
		{"malformed and present", map[string]any{"X-Calendar-Day": "40", "X-Note": true}, nil, "", 1, 1},
		{"partial bad value", "X-Calendar-Day: 40", true, "", 1, 1},
		{"bad type", map[string]any{"X-Calendar-Day": 9}, nil, "", 1, 0},
		{"budget", "X-Note: calendar\n" + strings.Repeat("X-Note: today\n", 512), nil, "", 1, 0},
		{"map content", map[string]any{"X-Calendar-Day": "9", "Content-Type": "application/json"}, nil, `{"name":"Morning"}`, 0, 0},
		{"map body check", map[string][]string{"X-Calendar-Day": {"9"}, "Content-Type": {"application/json"}}, nil, `{"title":"Morning"}`, 0, 1},
		{"explicit false", "X-Calendar-Day: 9", false, "", 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &Fortress{}
			f.contracts.schema = schema
			d := map[string]any{"method": "POST", "path": "/calendar", "headers": tt.headers}
			if tt.marker != nil {
				d["headers_truncated"] = tt.marker
			}
			if tt.body != "" {
				d["body"] = tt.body
			}
			e := &core.SecurityEvent{Type: "http_request", ObservationOnly: true, Details: d}
			f.enforceContracts(e)
			s := f.VerificationStats()
			if s.SchemaChecked != 1 || s.SchemaUnchecked != tt.unchecked || s.SchemaViolations != tt.invalid {
				t.Fatalf("got %d %d %d, want 1 %d %d", s.SchemaChecked, s.SchemaUnchecked, s.SchemaViolations, tt.unchecked, tt.invalid)
			}
		})
	}
}

func TestOfflineCalendarBodyState(t *testing.T) {
	schema := calendarHeaderSchema(t)
	for _, tt := range []struct {
		name               string
		details            map[string]any
		unchecked, invalid int64
	}{
		{"conflicting headers", map[string]any{"headers": http.Header{"X-Calendar-Day": {"7"}, "Content-Type": {"application/json", "application/problem+json"}}}, 1, 0},
		{"conflicting metadata", map[string]any{"content_type": "application/problem+json"}, 1, 0},
		{"equivalent metadata", map[string]any{"content_type": "Application/JSON"}, 0, 0},
		{"partial body", map[string]any{"body_truncated": true, "body": "{"}, 1, 0},
		{"malformed marker", map[string]any{"body_truncated": "partial", "body": "{"}, 1, 0},
		{"null marker", map[string]any{"body_truncated": nil}, 1, 0},
		{"body unavailable", map[string]any{"body": map[string]any{"name": "Tuesday"}}, 1, 0},
		{"complete body", map[string]any{"body_truncated": false, "body": "{"}, 0, 1},
		{"valid header kept", map[string]any{"headers": "X-Calendar-Day: 7\nContent-Type: application/json", "headers_truncated": true, "body": "{}"}, 1, 1},
		{"null header marker", map[string]any{"headers_truncated": nil, "headers": "X-Day: Tuesday"}, 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &Fortress{}
			f.contracts.schema = schema
			d := map[string]any{"method": "POST", "path": "/calendar", "headers": "X-Calendar-Day: 7\nContent-Type: application/json", "body": "{\"name\":\"Morning\"}"}
			for key, value := range tt.details {
				d[key] = value
			}
			f.enforceContracts(&core.SecurityEvent{Type: "api_request", ObservationOnly: true, Details: d})
			s := f.VerificationStats()
			if s.SchemaChecked != 1 || s.SchemaUnchecked != tt.unchecked || s.SchemaViolations != tt.invalid {
				t.Fatalf("got %d %d %d, want 1 %d %d", s.SchemaChecked, s.SchemaUnchecked, s.SchemaViolations, tt.unchecked, tt.invalid)
			}
		})
	}
}

func TestOfflineResponseHeaderFlags(t *testing.T) {
	for _, tt := range []struct {
		name     string
		flag     any
		state    core.InputState
		warnings int
	}{
		{"complete", false, core.InputReported, 1},
		{"partial", true, core.InputTruncated, 0},
		{"text", "partial", core.InputInconsistent, 0},
		{"number", 1, core.InputInconsistent, 0},
		{"null", nil, core.InputInconsistent, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &Fortress{pipeline: core.NewAlertPipeline(zerolog.Nop(), 4), toldAnswers: core.NewManyWatch(1, time.Hour, false)}
			f.checkSecurityMisconfiguration(&core.SecurityEvent{Type: "http_response", ObservationOnly: true, Details: map[string]any{
				"method": "GET", "path": "/calendar", "status_code": 200, "response_headers": "X-Note: Thursday", "response_headers_truncated": tt.flag,
			}})
			summary := f.Evidence()["response_header_inputs"].(core.InputSummary)
			if summary.Samples != 1 || summary.Last != tt.state || f.pipeline.Count() != tt.warnings {
				t.Fatalf("got %s and %d warnings, want %s and %d", summary.Last, f.pipeline.Count(), tt.state, tt.warnings)
			}
		})
	}
}

func TestOfflineCalendarListsAndPartialBlocks(t *testing.T) {
	// Header names in an operation override inherited names regardless of case.
	spec := `openapi: 3.1.0
info: {title: Calendar, version: "1"}
paths:
  /calendar:
    parameters:
      - {in: header, name: X-Months, schema: {type: integer}}
    get:
      parameters:
        - name: x-months
          in: header
          explode: true
          style: simple
          required: true
          schema:
            type: array
            minItems: 2
            maxItems: 4096
            items: {type: integer, minimum: 1, maximum: 12}
        - name: Accept
          in: header
          required: true
          schema: {type: integer}
        - name: Content-Type
          in: header
          required: true
          schema: {type: integer}
      responses:
        "200": {description: OK}
`
	schema, err := parseAPISchema([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name                        string
		values                      []string
		partial, unchecked, invalid bool
	}{
		{"two fields", []string{"10", "11"}, false, false, false},
		{"list and field", []string{"10, 11", "12"}, false, false, false},
		{"empty item", []string{"10,,12"}, false, false, true},
		{"one valid", []string{"10"}, true, true, false},
		{"one invalid", []string{"13"}, true, true, true},
		{"at item limit", []string{strings.Repeat("11,", 4095) + "12"}, false, false, false},
		{"above item limit", []string{strings.Repeat("11,", 4096) + "12"}, false, true, true},
		{"overflow first item", []string{"13," + strings.Repeat("11,", 4095) + "12"}, true, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := apiRequest{method: "GET", target: "/calendar", headers: http.Header{"X-Months": tt.values}, partialHeaders: tt.partial}
			got := schema.check(req)
			if (len(got.unchecked) > 0) != tt.unchecked || (len(got.violations) > 0) != tt.invalid {
				t.Fatalf("violations %v, unchecked %v", got.violations, got.unchecked)
			}
		})
	}
}

func TestOfflineCalendarDisabledAndPrivacy(t *testing.T) {
	f := &Fortress{pipeline: core.NewAlertPipeline(zerolog.Nop(), 4)}
	const label = "private-calendar-entry"
	e := &core.SecurityEvent{Type: "http_request", ObservationOnly: true, Details: map[string]any{
		"method": "POST", "path": "/calendar", "headers": map[string]string{"X-Calendar-Day": label, "X-Note": label},
	}}
	f.enforceContracts(e)
	if s := f.VerificationStats(); s.SchemaChecked != 0 || s.SchemaUnchecked != 0 || s.SchemaViolations != 0 || f.pipeline.Count() != 0 {
		t.Fatal("inactive contract changed counters")
	}
	f.contracts.schema = calendarHeaderSchema(t)
	f.enforceContracts(e)
	alerts := f.pipeline.GetAlerts(core.SeverityInfo, 4)
	if len(alerts) != 1 || alerts[0].Type != "schema_violation" || strings.Contains(alerts[0].Description, label) || !strings.Contains(alerts[0].Description, "X-Calendar-Day") {
		t.Fatal("expected only the declared name in the validation message")
	}
}
