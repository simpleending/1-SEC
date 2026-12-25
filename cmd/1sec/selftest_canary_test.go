package main

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/ransomware"
	"github.com/rs/zerolog"
)

// The self-test promises not to use the installation. Run from the engine's
// folder it must not read the live canary list and retire those files.
func TestSelfTestLeavesDeployedCanaries(t *testing.T) {
	t.Chdir(t.TempDir())
	guard := ransomware.New()
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{ransomware.ModuleName: {Enabled: true,
		Settings: map[string]any{"canary_dirs": []string{t.TempDir()}, "canary_check_seconds": 3600}}}}
	if err := guard.Start(context.Background(), nil, core.NewAlertPipeline(zerolog.Nop(), 8), cfg); err != nil {
		t.Fatal(err)
	}
	defer guard.Stop()
	files := guard.CanaryStatus().Paths
	if len(files) != 2 {
		t.Fatalf("deployed %d canaries, want 2", len(files))
	}
	if err := cmdSelfTest(nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("self-test removed a live canary: %v", err)
		}
	}
}
