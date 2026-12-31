package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestDispatcherViewShowsAlertOutputs(t *testing.T) {
	var out bytes.Buffer
	renderDispatcherEvidence(&out, []byte(`{"message":"webhook dispatcher not configured","outputs":[
		{"name":"siem","sent":3,"waiting":2,"failed":1,"dropped":0,"best_effort":true},
		{"name":"bad\u001b[2J","sent":-1},
		{"name":"mail","sent":1,"waiting":0,"failed":0,"dropped":0,"collecting":4,"held_by_hourly_limit":2,"not_listed":1}]}`), nil)
	got := out.String()
	for _, want := range []string{"Dispatcher: not configured", "siem: sent 3, waiting 2, failed 1, dropped 0 (udp, best effort)", "?: sent unknown",
		"mail: sent 1, waiting 0, failed 0, dropped 0 (email messages; alerts collecting 4, held by the hourly limit 2, not listed 1)"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") {
		t.Error("a control character reached the terminal")
	}
}
