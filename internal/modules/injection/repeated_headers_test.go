package injection

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestRepeatedRequestFieldsKeepEveryValue(t *testing.T) {
	for _, raw := range []any{
		"User-Agent: One\r\nCookie: view=day; language=fr\r\nuser-agent: Two\r\nCookie: view=week\r\nUser-Agent: One",
		http.Header{"User-Agent": {"One", "Two", "One"}, "Cookie": {"view=day; language=fr", "view=week"}},
		map[string]any{"User-Agent": []any{"One", "Two", "One"}, "cookie": []string{"view=day; language=fr", "view=week"}},
	} {
		e := &core.SecurityEvent{Type: "http_request", Details: map[string]any{"headers": raw}}
		fields, state := selectedFields(e)
		if state != core.InputReported || len(fields) != 2 || fields["header user-agent"] != "One\nTwo\nOne" || fields["header cookie"] != "day\nfr\nweek" {
			t.Fatalf("%T: unexpected %s or value order %v", raw, state, fields)
		}
	}
}

func TestRepeatedRequestFieldsBudget(t *testing.T) {
	for _, n := range []int{1, 2, 4, 8, 32, 128, 512, 513} {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf("Calendar %03d", i)
		}
		data := map[string][]string{"X-Api-Version": parts}
		e := &core.SecurityEvent{Type: "api_request", Details: map[string]any{"headers": data}}
		fields, state := selectedFields(e)
		want := core.InputReported
		if n > 512 {
			want = core.InputTruncated
		}
		if state != want || fields["header x-api-version"] != strings.Join(parts[:min(n, 512)], "\n") {
			t.Fatalf("%d values returned state %s or wrong sequence", n, state)
		}
	}
}

func BenchmarkOfflineRequestHeaders(b *testing.B) {
	for _, kind := range []string{"User-Agent", "Cookie"} {
		for _, n := range []int{1, 8, 64, 256} {
			b.Run(fmt.Sprintf("%s/%d", kind, n), func(b *testing.B) {
				values := make([]string, n)
				for i := range values {
					values[i] = fmt.Sprintf("Calendar edition %d weekly planner for the volunteer team", i)
					if kind == "Cookie" {
						values[i] = fmt.Sprintf("view=week-%d; language=fr; theme=paper", i)
					}
				}
				e := &core.SecurityEvent{Type: "http_request", Details: map[string]any{"headers": http.Header{kind: values}}}
				b.ReportAllocs()
				for b.Loop() {
					fields, state := selectedFields(e)
					if state != core.InputReported || len(fields) != 1 {
						b.Fatal(state)
					}
				}
			})
		}
	}
}

func TestOfflineRequestInputStates(t *testing.T) {
	for _, tt := range []struct {
		name  string
		extra map[string]any
		want  core.InputState
	}{
		{"source header cut", map[string]any{"headers_truncated": true}, core.InputTruncated},
		{"header flag type", map[string]any{"headers_truncated": "partial"}, core.InputInconsistent},
		{"body flag type", map[string]any{"body_truncated": nil}, core.InputInconsistent},
		{"preserve known cut", map[string]any{"headers_truncated": true, "body_truncated": "partial"}, core.InputTruncated},
		{"preserve local cut", map[string]any{"headers": strings.Repeat("X-Note: weekly\n", 513), "headers_truncated": false}, core.InputTruncated},
		{"false flags", map[string]any{"headers_truncated": false, "body_truncated": false}, core.InputReported},
		{"media case", map[string]any{"headers": http.Header{"Content-Type": {"Application/JSON; Charset=UTF-8"}}}, core.InputReported},
		{"media conflict", map[string]any{"headers": "Content-Type: text/plain"}, core.InputInconsistent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := map[string]any{"body": "{\"day\":\"Thursday\"}", "content_type": "application/json; charset=utf-8"}
			for k, v := range tt.extra {
				d[k] = v
			}
			fields, state := selectedFields(&core.SecurityEvent{Type: "api_request", Details: d})
			if state != tt.want || fields["body"] != d["body"] {
				t.Fatalf("state %s, want %s with raw body", state, tt.want)
			}
		})
	}
}

func TestOfflineRequestSelectionLimits(t *testing.T) {
	for _, n := range []int{maxNestedValues - 1, maxNestedValues, maxNestedValues + 1} {
		items := make([]any, n)
		for i := range items {
			items[i] = "day"
		}
		// Empty metadata after the last selected value is not a truncation.
		items = append(items, "", nil, 12)
		line := strings.Repeat("view=day; ", n) + "spare="
		for _, tt := range []struct {
			name, kind, key string
			details         map[string]any
			suffix          string
		}{
			{"variables", "graphql_request", "variables", map[string]any{"variables": map[string]any{"entries": items}}, ""},
			{"literals", "graphql_request", "query", map[string]any{"query": strings.Repeat("entry(label: \"day\") ", n)}, ""},
			{"cookie field", "api_request", "cookies", map[string]any{"cookies": line}, ""},
			{"cookie map", "http_request", "cookies", map[string]any{"cookies": map[string]any{"entry": items}}, ""},
			{"cookie lines", "http_request", "header cookie", map[string]any{"headers": http.Header{"Cookie": {line, "view=month"}}}, "\nmonth"},
		} {
			t.Run(fmt.Sprintf("%s-%d", tt.name, n), func(t *testing.T) {
				fields, state := selectedFields(&core.SecurityEvent{Type: tt.kind, Details: tt.details})
				want := core.InputReported
				if n > maxNestedValues {
					want = core.InputTruncated
				}
				expected := strings.TrimSuffix(strings.Repeat("day\n", min(n, maxNestedValues)), "\n") + tt.suffix
				if state != want || fields[tt.key] != expected {
					t.Fatalf("state %s, got %d bytes, want %s and %d bytes", state, len(fields[tt.key]), want, len(expected))
				}
			})
		}
	}
}

func TestOfflineRequestTypedValues(t *testing.T) {
	for _, tt := range []struct {
		name      string
		variables any
		expected  string
		state     core.InputState
	}{
		{"decoded", map[string]any{"b": []any{"Fri", "Sat"}, "a": "Thu"}, "Thu\nFri\nSat", core.InputReported},
		{"string slices", map[string][]string{"b": {"Fri", "Sat"}, "a": {"Thu"}}, "Thu\nFri\nSat", core.InputReported},
		{"string map", map[string]string{"b": "Fri", "a": "Thu"}, "Thu\nFri", core.InputReported},
		{"mixed", map[string]any{"b": []string{"Fri", "Sat"}, "a": "Thu"}, "Thu\nFri\nSat", core.InputReported},
		{"malformed keeps text", "{\"a\":\"Thu\"", "{\"a\":\"Thu\"", core.InputInconsistent},
		{"json", "{\"b\":[\"Fri\",\"Sat\"],\"a\":\"Thu\"}", "Thu\nFri\nSat", core.InputReported},
	} {
		t.Run(tt.name, func(t *testing.T) {
			details := map[string]any{"variables": tt.variables, "query": "entry(label: \"week\")"}
			fields, state := selectedFields(&core.SecurityEvent{Type: "graphql_request", Details: details})
			if state != tt.state || fields["variables"] != tt.expected || fields["query"] != "week" {
				t.Fatalf("unexpected state or fields %s %q", state, fields)
			}
		})
	}
}

func TestOfflineRequestMediaDetails(t *testing.T) {
	const body = "--Sheet\r\nContent-Disposition: form-data; name=\"day\"\r\n\r\nMonday\r\n--Sheet--\r\n"
	for _, pair := range [][2]string{
		{"multipart/form-data", "multipart/form-data; boundary=Sheet"},
		{"multipart/form-data; boundary=Sheet", "multipart/form-data"},
	} {
		d := map[string]any{"content_type": pair[0], "headers": map[string]string{"Content-Type": pair[1]}, "body": body}
		extras := map[string][]string{}
		fields, state := requestFields(&core.SecurityEvent{Type: "http_request", Details: d}, extras)
		if state != core.InputReported || fields["body"] != body || strings.Join(extras["body"], ",") != "day,Monday" {
			t.Fatalf("lost supplied boundary or field: %s", state)
		}
	}
	var nested any = "day"
	for range 129 {
		nested = []any{nested}
	}
	e := &core.SecurityEvent{Type: "graphql_request", Details: map[string]any{"variables": nested, "query": "entry(label: \"week\")"}}
	if fields, state := selectedFields(e); state != core.InputTruncated || fields["query"] != "week" {
		t.Fatal("deep variable must not discard other fields or report complete")
	}
}

func TestOfflineRequestKeySelection(t *testing.T) {
	for _, n := range []int{4, 7, 8, 9, 16, 64} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			d := map[string]any{"path": "/agenda", "query": "day=Fri", "headers": http.Header{"User-Agent": {"Planner"}, "Origin": {"calendar.example"}}, "body": ""}
			for i := len(d); i < n; i++ {
				d[fmt.Sprintf("label-%d", i)] = "unselected"
			}
			e := &core.SecurityEvent{Type: "api_request", ObservationOnly: true, Details: d}
			fields, state := selectedFields(e)
			if state != core.InputReported || len(fields) != 4 || fields["path"] != "/agenda" || fields["query"] != "day=Fri" || fields["header user-agent"] != "Planner" || fields["header origin"] != "calendar.example" {
				t.Fatal("selection changed with metadata count", state, fields)
			}
			d["query"] = 42
			if fields, state = selectedFields(e); state != core.InputUnavailable || len(fields) != 3 {
				t.Fatal("invalid field hidden", state, fields)
			}
			e.Type = "graphql_request"
			d["query"] = "entry(label: \"week\")"
			if fields, state = selectedFields(e); state != core.InputReported || fields["query"] != "week" {
				t.Fatal("query type ignored", state, fields)
			}
		})
	}
}
