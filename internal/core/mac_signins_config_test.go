package core

import (
	"runtime"
	"testing"
)

func TestMacSignInSettings(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Collectors = CollectorsConfig{Enabled: true, Sources: []CollectorConfig{{Type: "macos_signins"}}}
	cfg.DefaultJournalState() // as the engine does before it checks
	if err := cfg.Collectors.Validate(); (err == nil) != (runtime.GOOS == "darwin") {
		t.Error(err)
	}
	cfg.Collectors.Sources[0].LogPath = "x"
	if cfg.Collectors.Validate() == nil {
		t.Error("a path must be refused")
	}
}
