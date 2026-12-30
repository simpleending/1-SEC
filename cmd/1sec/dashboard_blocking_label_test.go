package main

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestBlockingLabelNeedsLiveMode(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name         string
		enabled, dry *bool
		want         string
		warn         bool
	}{
		{"live", &yes, &no, "works", false},
		{"recording", &yes, &yes, "dry run", true},
		{"disabled", &no, &no, "off", true},
		{"disabled despite dry run", &no, &yes, "off", true},
		{"disabled without dry run", &no, nil, "off", true},
		{"missing dry run", &yes, nil, "unknown", true},
		{"missing enabled", nil, &no, "unknown", true},
		{"absent settings", nil, nil, "unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := core.BlockingState{Works: true, Blocked: 2}
			got, warn := blockingText(&input, tc.enabled, tc.dry, 0)
			if got != tc.want+"   2 blocked now" || warn != tc.warn {
				t.Fatalf("got %q, warn=%t", got, warn)
			}
			input.Blocked = 12
			short, _ := blockingText(&input, tc.enabled, tc.dry, 23)
			if len(short) > 23 || !strings.Contains(short, "12 blocked") || !strings.HasPrefix(short, tc.want) {
				t.Errorf("narrow label %q", short)
			}
		})
	}
}

func TestBlockingLabelKeepsReasonCountAndSettingSeparate(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		in   *core.BlockingState
		want string
		warn bool
	}{
		{nil, "", false},
		{&core.BlockingState{}, "unknown", true},
		{&core.BlockingState{Works: true}, "works", false},
		{&core.BlockingState{Problem: "it needs administrator rights"}, "off: it needs administrator rights", true},
		{&core.BlockingState{Problem: "earlier setting", Blocked: 3}, "off   3 blocked now: earlier setting", true},
		{&core.BlockingState{Works: true, Problem: "inconsistent"}, "unknown: conflicting report", true},
		{&core.BlockingState{Problem: "\x1b[31mexample\x1b[0m\nline"}, "off: example line", true},
		{&core.BlockingState{Blocked: -1}, "unknown, count unknown", true},
	} {
		got, warn := blockingText(tc.in, &yes, &no, 0)
		if got != tc.want || warn != tc.warn {
			t.Errorf("got %q (warn=%t), want %q (warn=%t)", got, warn, tc.want, tc.warn)
		}
	}
}

func TestBlockingLabelPrioritizesTheCount(t *testing.T) {
	yes, no := true, false
	b := &core.BlockingState{Works: true, Problem: "conflict", Blocked: 1234}
	got, warn := blockingText(b, &yes, &no, 23)
	if !warn || got != "unknown, 1234 blocked" {
		t.Fatalf("narrow conflict: %q", got)
	}
	b.Blocked = 123456789
	got, warn = blockingText(b, &yes, &no, 23)
	if !warn || got != "unknown, blocks > 0" {
		t.Fatalf("partial number shown: %q", got)
	}
}
