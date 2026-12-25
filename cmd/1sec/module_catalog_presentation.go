package main

import "fmt"

const moduleCatalogScopeNote = "Built-in catalog only; live registration and runtime status not checked."

func moduleCatalogTitle(listed int) string {
	return fmt.Sprintf("Built-in module catalog (%d listed)", listed)
}

// moduleInfoConfigurationLabel describes the effective configuration (which
// may come from defaults) only, not whether the module is running.
func moduleInfoConfigurationLabel(enabled bool) string {
	if enabled {
		return "enabled (defaults may apply; runtime not checked)"
	}
	return "disabled (defaults may apply; runtime not checked)"
}
