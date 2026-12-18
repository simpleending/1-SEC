package main

import (
	"strings"
	"testing"
)

func TestConsoleWideIdentityMaintainsControls(t *testing.T) {
	s := testConsole(t, "--theme", "ocean")
	wide := s.frame(88, 18)
	if !strings.Contains(wide, "/1\\   1SEC  /  Console") ||
		!strings.Contains(wide, "\\_/   Read-only command help") ||
		!strings.Contains(wide, "OFFLINE") || !strings.Contains(wide, "Ctrl+C") ||
		strings.Contains(wide, "Providers") || strings.Contains(wide, "model references") ||
		strings.Count(wide, "\r\n") >= 18 {
		t.Fatal("wide console lost its identity, offline boundary, or controls")
	}
	consoleType(s, "/doctor --plan\r")
	reference := s.frame(88, 16)
	if !strings.Contains(reference, "1sec doctor") ||
		!strings.Contains(reference, "Esc back") || strings.Count(reference, "\r\n") >= 16 {
		t.Fatal("wide identity displaced the keyboard reference or footer")
	}
	for _, size := range [][2]int{{42, 20}, {88, 14}, {32, 10}} {
		text := s.frame(size[0], size[1])
		if strings.Contains(text, "/1\\") || !strings.Contains(text, "1SEC   /   Console") ||
			!strings.Contains(text, "OFFLINE") {
			t.Fatal("compact console should use its existing plain identity and state")
		}
	}
	plain := testConsole(t, "--theme", "ocean", "--no-color").frame(88, 18)
	if strings.Contains(plain, "/1\\") || strings.Contains(plain, "\x1b[1;96m") ||
		!strings.Contains(plain, "1SEC   /   Console") || !strings.Contains(plain, "OFFLINE") {
		t.Fatal("forced plain contrast mode picked up the wide treatment")
	}
}
