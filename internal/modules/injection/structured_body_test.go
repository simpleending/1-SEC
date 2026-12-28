package injection

import (
	"github.com/1sec-project/1sec/internal/core"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestRequestBodyFormats(t *testing.T) {
	const part = "--section\r\nContent-Disposition: form-data; name=\"day\"\r\n\r\nMonday\r\n--section--\r\n"
	for _, tc := range []struct {
		label, typ, body string
		state            core.InputState
		want             []string
	}{
		{"brackets in text", "application/json", `{"title":"` + strings.Repeat("[", 35) + `"}`, core.InputReported, nil},
		{"long valid", "application/json", `{"title":"` + strings.Repeat("a", 1024) + `"}`, core.InputReported, nil},
		{"literal", "application/json", `{"day":"Monday"}`, core.InputReported, nil},
		{"duplicate", "application/problem+json; charset=utf-8", `{"d\u0061y":"M\u006fnday","day":["T\u0075esday"]}`, core.InputReported, []string{"day", "Monday", "Tuesday"}},
		{"incomplete", "application/json", `{"name":`, core.InputInconsistent, nil},
		{"trailing", "application/json", `{} {}`, core.InputInconsistent, nil},
		{"depth", "application/json", strings.Repeat("[", 33) + strings.Repeat("]", 33), core.InputTruncated, nil},
		{"width", "application/json", `[` + strings.Repeat("1,", 1000) + "1]", core.InputTruncated, nil},
		{"limit", "application/json", strings.Repeat(" ", core.LongText+1), core.InputTruncated, nil},
		{"encoded", "application/x-www-form-urlencoded", "day=Monday+morning&day=Tuesday%20evening&%64ay=Wed", core.InputReported, []string{"Monday morning", "Tuesday evening", "day"}},
		{"invalid form", "application/x-www-form-urlencoded", "day=%&day=Monday+morning", core.InputInconsistent, []string{"Monday morning"}},
		{"multipart", "multipart/form-data; boundary=section", part, core.InputReported, []string{"day", "Monday"}},
		{"missing boundary", "multipart/form-data", part, core.InputInconsistent, nil},
		{"missing close", "multipart/form-data; boundary=section", strings.Split(part, "Monday")[0], core.InputInconsistent, []string{"day"}},
		{"upload", "multipart/form-data; boundary=section", strings.Replace(part, `name="day"`, `name="day"; filename="day.txt"`, 1), core.InputUnavailable, []string{"day", "day.txt"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var got []string
			state := bodyValues(tc.body, tc.typ, func(s string) { got = append(got, s) })
			if state != tc.state || !slices.Equal(got, tc.want) {
				t.Fatalf("state %s fields %q", state, got)
			}
		})
	}
}

func TestRequestBodyPreservesRawAndBoundaries(t *testing.T) {
	e := core.NewSecurityEvent("demo", "http_request", core.SeverityInfo, "")
	body := `{"day":"M\u006fnday","day":"M\u006fnday"}`
	e.Details["body"] = body
	e.Details["headers"] = http.Header{"Content-Type": {"application/json"}, "User-Agent": {"Weekly", "Planner"}}
	extras := map[string][]string{}
	raw, state := requestFields(e, extras)
	if state != core.InputReported || raw["body"] != body || raw["header user-agent"] != "Weekly\nPlanner" || len(extras["body"]) != 2 {
		t.Fatal("missing input", state)
	}
	// A harmless marker isolates matching and deduplication from product rules.
	s := New()
	s.patterns = []Pattern{{Name: "day", Category: "calendar", Severity: core.SeverityInfo, Regex: regexp.MustCompile(`(?i)^Monday$`)}}
	if got := s.fieldDetections(raw["body"], "body", extras["body"]); len(got) != 1 || got[0].Source != "body" {
		t.Fatal(got)
	}
	e.Details["content_type"] = "text/html"
	if _, state = selectedFields(e); state != core.InputInconsistent {
		t.Fatal(state)
	}
	e.Details["headers"] = nil
	e.Details["content_type"] = "application/x-www-form-urlencoded"
	e.Details["body"] = strings.Repeat("day=Monday+morning&", 65)
	extras = map[string][]string{}
	if _, state = requestFields(e, extras); state != core.InputTruncated || len(extras["body"]) != 64 {
		t.Fatal(state)
	}
}

func TestRequestBodyOversizedHeaders(t *testing.T) {
	e := core.NewSecurityEvent("demo", "http_request", core.SeverityInfo, "")
	e.Details["headers"] = "User-Agent: Calendar\nX-Note: " + strings.Repeat("a", core.LongText)
	raw, state := selectedFields(e)
	if state != core.InputTruncated || raw["header user-agent"] != "Calendar" {
		t.Fatal("lost complete lines")
	}
}
