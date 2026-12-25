package main

import "testing"

func TestWaitingTimeIsReadable(t *testing.T) {
	for value, want := range map[any]string{6e11: "10m", 5.4e12: "1h30m", 3.6e12: "1h", 4.5e10: "45s", 9e10: "1m30s", 0.0: "0s", nil: "?"} {
		if got := waitingTime(value); got != want {
			t.Errorf("%v: %q, want %q", value, got, want)
		}
	}
}
