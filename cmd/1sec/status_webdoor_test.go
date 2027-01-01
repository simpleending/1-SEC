package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestStatusShowsTheWebDoor(t *testing.T) {
	show := func(body string) string {
		var status map[string]any
		if err := json.Unmarshal([]byte(body), &status); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		writeWebDoor(&b, status)
		return b.String()
	}
	if got := show(`{}`) + show(`{"web_door":"x"}`); got != "" {
		t.Error(got)
	}
	got := show(`{"web_door":{"mode":"report only, because enforcement.dry_run is true\u001b[2J","asked":9,"reported":2,"held_back":2,"late":1,"unchecked":0,"refused_limit":4,"refused_rule":1,"sent_to_check":6}}`)
	for _, want := range []string{"report only, because enforcement.dry_run is true", "asked 9", "2 would have been refused", "1 findings came after", "refused 4 over a limit, 1 by your own rules", "human check 6 times"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing in %s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[2J") || strings.Contains(got, "not searched") {
		t.Errorf("%q", got)
	}
}

func TestCheckWarnsThatDryRunKeepsTheDoorOpen(t *testing.T) {
	const want = "the web door only reports and refuses nothing"
	cfg := core.DefaultConfig()
	cfg.WebDoor = core.WebDoorConfig{Enabled: true, Block: []core.WebDoorBlock{{Path: "/*", Rules: []string{"sqli"}}}}
	for _, c := range []struct {
		enforcement *core.EnforcementConfig
		warn        bool
	}{{nil, false}, {&core.EnforcementConfig{DryRun: true}, true}, {&core.EnforcementConfig{Enabled: true}, false}} {
		cfg.Enforcement = c.enforcement
		if warnings, _ := validateCLIConfig(cfg); strings.Contains(strings.Join(warnings, "\n"), want) != c.warn {
			t.Errorf("%+v: %v", c.enforcement, warnings)
		}
	}
}
