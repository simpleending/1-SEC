package main

import (
	"fmt"
	"math"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/datapoisoning"
)

// checkModuleValues runs only for config --validate, after the module
// schemas pass and before any optional file checks. It starts no module.
func checkModuleValues(cfg *core.Config) (string, []string) {
	var issues []string
	warning, err := datapoisoning.CheckSourceConfig(cfg)
	if err != nil {
		issues = append(issues, err.Error())
	}

	// The four API limits are counts. Their consumers convert to int,
	// whereas the IoT multiplier keeps its fractional part.
	if cfg.IsModuleEnabled("api_fortress") {
		settings := cfg.GetModuleSettings("api_fortress")
		for _, key := range []string{"api_max_rpm", "bola_threshold", "graphql_max_aliases", "graphql_max_depth"} {
			if _, set := settings[key]; !set {
				continue
			}
			if n, ok := core.PositiveSetting(settings, key); !ok || n != math.Trunc(n) {
				issues = append(issues, fmt.Sprintf("modules.api_fortress.settings.%s must be a whole number from 1 to %d", key, math.MaxInt32))
			}
		}
	}
	if cfg.IsModuleEnabled("iot_shield") {
		settings := cfg.GetModuleSettings("iot_shield")
		const key = "behavior_spike_threshold"
		if _, set := settings[key]; set {
			if _, ok := core.PositiveSetting(settings, key); !ok {
				issues = append(issues, fmt.Sprintf("modules.iot_shield.settings.%s must be a number above 0 and at most %d", key, math.MaxInt32))
			}
		}
	}
	if len(issues) != 0 {
		return "", issues
	}
	return warning, nil
}
