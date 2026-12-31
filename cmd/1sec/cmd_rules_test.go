package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesCheck(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	put("good.yml", "title: Shadow\nlogsource: {category: process_creation}\ndetection:\n  s: {CommandLine|contains: /etc/shadow}\n  condition: s\n")
	bad := put("bad.yml", "title: Bad\ndetection: {condition: x}\n")
	events := put("events.jsonl", `{"type":"process_start","details":{"command_line":"cat /etc/shadow"}}`+"\n"+`{"type":"process_start","details":{"command_line":"ls"}}`)

	out, _, code := runCommand(t, nil, "rules", "check", dir, "--events", events)
	if code != 0 || !strings.Contains(out, "1 rules can be used") || !strings.Contains(out, "1 refused") || !strings.Contains(out, "2 events read, 1 matches") || !strings.Contains(out, "line 1: Shadow") {
		t.Fatalf("%d: %s", code, out)
	}
	for _, args := range [][]string{{"check", "--strict", dir}, {"check", bad}, {"check"}, {"check", filepath.Join(dir, "none")}, {"check", dir, "--events", bad}} {
		if _, _, code := runCommand(t, nil, append([]string{"rules"}, args...)...); code != 1 {
			t.Errorf("%v: exit code %d", args, code)
		}
	}
}
