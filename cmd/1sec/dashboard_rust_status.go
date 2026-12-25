package main

// rustComponentStatusLabel presents only the engine's reported optional component
// state. It does not establish module capability, coverage, or detector health.
func rustComponentStatusLabel(state string) string {
	switch state {
	case "disabled":
		return "disabled"
	case "running":
		return "reported running"
	case "enabled_not_running":
		return "configured, not running"
	default:
		return "unknown"
	}
}
