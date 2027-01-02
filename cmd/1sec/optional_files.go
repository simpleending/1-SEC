package main

import (
	"context"
	"io"
	"slices"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// readOnlyStart lists the modules that only read local files when they start.
// The others also place decoy files, follow a dataset or start a sensor.
var readOnlyStart = []string{
	"network_guardian", "api_fortress", "iot_shield", "injection_shield", "supply_chain", "auth_fortress",
	"deepfake_shield", "quantum_crypto", "ai_containment", "cloud_posture",
}

// optionalFileIssues loads the files of the optional checks as the engine will,
// so that a missing or damaged one is found before the engine is restarted.
func optionalFileIssues(cfg *core.Config) (issues []string) {
	level := zerolog.GlobalLevel()
	zerolog.SetGlobalLevel(zerolog.Disabled)
	defer zerolog.SetGlobalLevel(level)
	stopped, stop := context.WithCancel(context.Background())
	stop() // background work ends at once
	var ready []core.Module
	for _, m := range builtinModules() {
		if !cfg.IsModuleEnabled(m.Name()) || !slices.Contains(readOnlyStart, m.Name()) {
			continue
		}
		if err := m.Start(stopped, nil, core.NewAlertPipeline(zerolog.New(io.Discard), 100), cfg); err != nil {
			issues = append(issues, "module "+m.Name()+": "+err.Error())
			continue
		}
		ready = append(ready, m)
		_ = m.Stop()
	}
	if cfg.WebDoor.Enabled && len(issues) == 0 {
		if _, err := cfg.WebDoor.Judges(ready); err != nil {
			issues = append(issues, err.Error())
		}
		if _, err := cfg.WebDoor.ReadCountries(); err != nil {
			issues = append(issues, err.Error())
		}
	}
	return issues
}
