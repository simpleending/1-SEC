package main

import "testing"

func TestRustComponentStatusLabel(t *testing.T) {
	for _, tc := range []struct{ name, wire, want string }{
		{"disabled", "disabled", "disabled"},
		{"reported running", "running", "reported running"},
		{"configured, not running", "enabled_not_running", "configured, not running"},
		{"not reported", "", "unknown"},
		{"future value", "FUTURE_STATUS", "unknown"},
		{"whitespace only", " ", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rustComponentStatusLabel(tc.wire); got != tc.want {
				t.Fatalf("label = %q, want %q", got, tc.want)
			}
		})
	}
}
