package main

import (
	"errors"

	"github.com/1sec-project/1sec/internal/core"
)

// A catalog card does not imply a module is enabled. In particular, config
// read/decode errors must not leak a path or YAML contents in either mode.
func loadModuleInfoConfig(path string) (*core.Config, error) {
	cfg, err := core.LoadConfig(path)
	if err != nil || cfg == nil {
		return nil, errors.New("module configuration could not be read or validated; no settings or status were reported")
	}
	return cfg, nil
}
