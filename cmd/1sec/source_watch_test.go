package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSourceWatchStatusLines(t *testing.T) {
	for text, want := range map[string][]string{
		`{}`: {"", ""},
		`{"source_watch":{"sources":3,"learning":2,"silent":[]}}`: {"3 watched, 2 without a known quiet time yet", ""},
		`{"source_watch":{"sources":3,"omitted":4,"silent":[{"source":"auth (source 1)","kind":"unreadable","since":"2027-01-04T10:00:00Z"}]}}`: {
			"auth (source 1) cannot be read since 2027-01-0", ""},
		`{"alive_call":{"host":"monitor.example","failures":0}}`: {"", "monitor.example, never answered yet"},
		`{"alive_call":{"host":"monitor.example","failures":3,"problem":"the server answered with HTTP 500\u001b[2J","last_ok":"2027-01-04T10:00:00Z"}}`: {
			"", "failed 3 times: the server answered with HTTP 500"},
	} {
		var status map[string]any
		if err := json.Unmarshal([]byte(text), &status); err != nil {
			t.Fatal(err)
		}
		for i, got := range []string{sourceWatchLine(status), aliveLine(status)} {
			if !strings.Contains(got, want[i]) || want[i] == "" && got != "" || strings.Contains(got, "\x1b[2J") {
				t.Errorf("%s: %q, want %q", text, got, want[i])
			}
		}
	}
}
