package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

const localAdvisorySetupUsage = "use setup --local-advisory <llama_cpp|ollama|lm_studio|mlx_lm> --endpoint <loopback-origin> --model <loaded-id> --config <new-path> [--confirm-isolated-runtime]"

// A creating setup action, not an installation. It uses the same parser as the
// advisory worker and writes a new dry-run rules config without touching existing
// config, contacting the runtime, reading keys, or starting the engine.
func runLocalAdvisorySetup(args []string, out io.Writer, publish func(string, []byte) error) (bool, error) {
	found := false
	for i, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		if name != "--local-advisory" && name != "-local-advisory" {
			continue
		}
		if i != 0 || arg != "--local-advisory" {
			return true, errors.New(localAdvisorySetupUsage)
		}
		found = true
	}
	if !found {
		return false, nil
	}
	usage := errors.New(localAdvisorySetupUsage)
	if len(args) < 2 {
		return true, usage
	}
	runtime, args := args[1], args[2:]
	var endpoint, model, path string
	var isolated bool
	for len(args) > 0 {
		if args[0] == "--confirm-isolated-runtime" {
			if isolated {
				return true, usage
			}
			isolated, args = true, args[1:]
			continue
		}
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" ||
			strings.HasPrefix(args[1], "-") || strings.ContainsAny(args[1], "\x00\r\n") {
			return true, usage
		}
		var dest *string
		switch args[0] {
		case "--endpoint":
			dest = &endpoint
		case "--model":
			dest = &model
		case "--config":
			dest = &path
		default:
			return true, usage
		}
		if *dest != "" {
			return true, usage
		}
		*dest, args = args[1], args[2:]
	}
	if endpoint == "" || model == "" || path == "" || !localDraftPath(path) {
		return true, usage
	}
	if isolated && runtime == "llama_cpp" {
		return true, errors.New("--confirm-isolated-runtime is for the Ollama, LM Studio and MLX-LM profiles")
	}
	fields := map[string]any{"endpoint": endpoint, "model": model}
	if isolated {
		fields["confirm_isolated_runtime"] = true
	}
	settings := map[string]any{runtime: fields}
	if selected, err := aiengine.ValidateLocalAdvisorySettings(settings); err != nil {
		return true, fmt.Errorf("local advisory settings: %w", err)
	} else if !selected {
		return true, usage
	}

	base, err := rulesOnlyConfig(core.PresetSafe)
	if err != nil {
		return true, err
	}
	cfg, err := decodeRulesOnlyConfig(base)
	if err != nil {
		return true, err
	}
	cfg.Modules["ai_analysis_engine"] = core.ModuleConfig{Enabled: true, Settings: settings}
	if _, errs := cfg.Validate(); len(errs) != 0 {
		return true, errors.New("generated local advisory config failed validation")
	}
	data, err := marshalRulesOnlyConfig(cfg)
	if err != nil {
		return true, errors.New("could not encode local advisory config")
	}
	if err := publish(path, data); err != nil {
		return true, err
	}
	_, err = io.WriteString(out, "Created a new local advisory config with rules in dry-run mode. The runtime was not contacted and the engine was not started.\n")
	return true, err
}
