//go:build !linux && !windows && !darwin

package runtime

func newProcessSource() (processSource, error) { return nil, errProcessMonitorUnsupported }
