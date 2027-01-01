package core

import (
	"runtime"
	"strings"
	"testing"
)

func TestWindowsEventsSettings(t *testing.T) {
	check := func(sources ...CollectorConfig) error {
		return CollectorsConfig{Enabled: true, Sources: sources}.Validate()
	}
	plain := CollectorConfig{Type: "windows_events"}
	if runtime.GOOS != "windows" {
		if err := check(plain); err == nil || !strings.Contains(err.Error(), "works only on Windows") {
			t.Fatalf("%v", err)
		}
		return
	}
	for _, source := range []CollectorConfig{plain, {Type: "windows_events", Groups: []string{"defender", "shares"}, CheckpointDir: "x"}} {
		if err := check(source); err != nil {
			t.Errorf("%+v: %v", source, err)
		}
	}
	for want, sources := range map[string][]CollectorConfig{
		`"defnder" is unknown`:    {{Type: "windows_events", Groups: []string{"defnder"}}},
		"there twice":             {{Type: "windows_events", Groups: []string{"logs", "logs"}}},
		"log_path is not used":    {{Type: "windows_events", LogPath: "Security"}},
		"only one windows_events": {plain, plain},
		`the windows_signins sou`: {plain, {Type: "windows_signins"}},
		`the sysmon source would`: {{Type: "sysmon", LogPath: "x.json"}, plain},
		"groups works only with":  {{Type: "windows_signins", Groups: []string{"logs"}}},
		"checkpoint_dir requires": {{Type: "windows_signins", CheckpointDir: "x"}},
	} {
		if err := check(sources...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if err := check(CollectorConfig{Type: "windows_events", Groups: []string{"logs"}}, CollectorConfig{Type: "windows_signins"}, CollectorConfig{Type: "sysmon", LogPath: "x"}); err != nil {
		t.Errorf("different records: %v", err)
	}
	for _, group := range WindowsEventExtraGroups {
		for _, usual := range plain.WindowsGroups() {
			if usual == group {
				t.Errorf("%s is read without being asked for", group)
			}
		}
	}
	cfg := DefaultConfig()
	cfg.Collectors = CollectorsConfig{Enabled: true, Sources: []CollectorConfig{plain}}
	cfg.DefaultJournalState()
	if cfg.Collectors.Sources[0].CheckpointDir == "" {
		t.Error("no folder for the place in the logs")
	}
}
