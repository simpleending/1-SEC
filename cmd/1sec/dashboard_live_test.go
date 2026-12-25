package main

import (
	"strings"
	"testing"
)

func TestLiveSnapshotShowsEveryPart(t *testing.T) {
	raw := []byte(`{"version":"v","timestamp":"2026-12-24T00:00:00Z","logShared":true,
	"modules":[{"name":"supply_chain","enabled":true,"state":"working","handled":3,"failed":1,"checks":[{"label":"build provenance / trusted","value":"2"}]},
	{"name":"iot_shield","enabled":false,"state":"not_running","checks":[]}],
	"parts":[{"name":"archive","checks":[{"label":"state","value":"off"}]}],
	"alerts":[{"id":"1","timestamp":"2026-12-24T00:00:00Z","severity":"HIGH","status":"FALSE_POSITIVE","module":"supply_chain","title":"Bad\u001b[2J package"}],
	"log":[{"timestamp":"2026-12-24T00:00:01Z","level":"warn","component":"bus","message":"slow"}]}`)
	text, err := liveSnapshot(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MODULES", "3 events, 1 failed", "build provenance / trusted: 2", "iot_shield", "off", "ENGINE PARTS", "archive", "NEWEST ALERTS", "FALSE_POSITIVE", "LIVE LOG", ":00:01  warn"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Error("terminal control characters reached the screen")
	}
	if only, _ := liveSnapshot(raw, "SLOW"); strings.Contains(only, "MODULES") || !strings.Contains(only, "LIVE LOG") {
		t.Errorf("filter kept:\n%s", only)
	}
	if _, err := liveSnapshot([]byte(`{}`), ""); err == nil {
		t.Error("an empty answer was accepted")
	}
}
