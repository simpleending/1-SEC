//go:build !linux && !windows

package core

import "errors"

// FindProcess is not available here: no sensor of this engine names a program
// by its number on this system.
func FindProcess(uint32) (ProcessRun, error) {
	return ProcessRun{}, errors.New("not available on this system")
}

func endProcess(ProcessRun) error {
	return errors.New("stopping one exact program is not available on this system")
}
