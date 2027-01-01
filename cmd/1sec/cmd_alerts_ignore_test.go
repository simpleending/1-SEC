package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestExceptionOfferIsTheExactCommand(t *testing.T) {
	row := `"exception":{"conditions":[{"name":"kind","value":"auth / brute"},{"name":"address","value":"192.0.2.7"}]}`
	got := exceptionOffer([]byte(`{"possible":true,`+row+`}`), "abc")
	if !strings.Contains(got, `1sec alerts ignore abc --for 30d --reason "write why"`+"\n") || !strings.Contains(got, "address 192.0.2.7") {
		t.Fatal(got)
	}
	got = exceptionOffer([]byte(`{"possible":true,"needs_accept_risk":true,"needs_include_critical":true,`+row+`}`), "abc")
	if !strings.Contains(got, "--critical --accept-risk") || !strings.Contains(got, "outsider") {
		t.Fatal(got)
	}
	for _, body := range []string{"", "404 page not found", `{"possible":false}`} {
		if got := exceptionOffer([]byte(body), "abc"); got != "" {
			t.Errorf("%q: %q", body, got)
		}
	}
}

func TestExceptionListShowsWhoAndWhy(t *testing.T) {
	body := []byte(`{"status":{"active":1},"exceptions":[{"id":"ex-1","reason":"old job","author":"anna","hits":3,"include_critical":true,
		"conditions":[{"name":"address","value":"192.0.2.7\u001b[2J"}]}],"ended":[{"id":"ex-0","ended_by":"bob"}]}`)
	var out bytes.Buffer
	if err := renderExceptions(&out, body, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ex-1", "3 alerts kept quiet", "old job", "anna", "critical", "1 ended"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing: %s", want, &out)
		}
	}
	if strings.Contains(out.String(), "\x1b[2J") {
		t.Error("prints control characters")
	}
	out.Reset()
	if err := renderExceptions(&out, body, true); err != nil || !strings.Contains(out.String(), "removed by bob") {
		t.Error(err, &out)
	}
	if renderExceptions(&out, []byte(`{}`), false) == nil {
		t.Error("an answer without a list is no empty list")
	}
}

func TestTableHidesExceptedAlertsWithACount(t *testing.T) {
	rows := []any{map[string]any{"id": "a"}, map[string]any{"id": "b", "excepted_by": "ex-1"}, map[string]any{"id": "c", "excepted_by": nil}}
	shown, hidden := withoutExcepted(rows)
	if len(shown) != 2 || hidden != 1 {
		t.Fatal(shown, hidden)
	}
	var out bytes.Buffer
	renderAlertReport(&out, FormatTable, map[string]any{"kept_quiet": hidden}, nil)
	if !strings.Contains(out.String(), "1 alerts are not shown") {
		t.Fatal(&out)
	}
}

func TestExceptionStatusLine(t *testing.T) {
	for want, status := range map[string]map[string]any{
		"":                           {},
		"none":                       {"alert_exceptions": map[string]any{"active": 0}},
		"2 active, 9 alerts":         {"alert_exceptions": map[string]any{"active": 2, "alerts_kept_quiet": 9}},
		"1 ended in the last 7 days": {"alert_exceptions": map[string]any{"ended_last_7_days": 1}},
		"every alert goes out: torn": {"alert_exceptions": map[string]any{"problem": "torn"}},
	} {
		if got := exceptionStatusLine(status); !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("%q: %q", want, got)
		}
	}
}
