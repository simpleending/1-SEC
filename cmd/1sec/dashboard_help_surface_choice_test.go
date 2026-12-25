package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestDashboardHelpSeparatesFreeTerminalFromPaidFleet(t *testing.T) {
	var dst strings.Builder
	plain := func(s string) string { return s }
	printHelp := func(pattern string, args ...any) (int, error) {
		return fmt.Fprintf(&dst, pattern, args...)
	}
	if !renderCommandHelp("dashboard", printHelp, plain, plain) {
		t.Fatal("dashboard help was not found")
	}
	intro, flags, found := strings.Cut(dst.String(), "FLAGS")
	const url = "https://1-sec.dev/dashboard"
	if !found || !strings.Contains(intro, "Free terminal dashboard: no Fleet subscription required.") ||
		!strings.Contains(intro, "paid web dashboard, sign in to Fleet:") ||
		strings.Count(intro, url) != 1 || !strings.Contains(intro, "\n  "+url+"\n") {
		t.Fatalf("dashboard chooser missing from help introduction: %q", intro)
	}
	if !strings.Contains(flags, "--web") || !strings.Contains(flags, "retired local browser option; no network request") {
		t.Fatal("existing offline --web explanation was lost")
	}
	for _, width := range []int{32, 48, 79} {
		lines := consoleWrap(intro, width)
		matches := 0
		for _, line := range lines {
			if line == url {
				matches++
			}
			if len(line) > width {
				t.Fatalf("%d: oversized line: %q", width, line)
			}
		}
		if matches != 1 {
			t.Fatalf("%d: Fleet URL not a single copyable line: %q", width, lines)
		}
	}
}
