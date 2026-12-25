package main

import (
	"fmt"
	"testing"
)

func TestLogsAfterTheLastOneSeen(t *testing.T) {
	logs := []any{}
	for i := range 5 {
		logs = append(logs, map[string]any{"timestamp": fmt.Sprint(i), "message": "same text"})
	}
	for last, want := range map[string]struct {
		lines int
		gap   bool
	}{
		"":            {5, false},
		"1|same text": {3, false},
		"4|same text": {0, false},
		"9|same text": {5, true},
	} {
		if after, gap := logsAfter(last, logs); len(after) != want.lines || gap != want.gap {
			t.Errorf("%q: %d lines, gap %v", last, len(after), gap)
		}
	}
	if after, gap := logsAfter("1|same text", nil); len(after) != 0 || gap {
		t.Error("an empty answer is no gap")
	}
}
