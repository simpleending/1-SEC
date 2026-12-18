package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

const localPlanUsage = "the requested local profile is unavailable; use setup --plan for no-execution guidance"

// The only input is a public runtime selector. Keep every line commented so
// redirecting this reference cannot enable AI or assert runtime isolation.
func runLocalSetupPlan(args []string, out io.Writer) (bool, error) {
	seen := false
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		if name == "--local-plan" || name == "-local-plan" {
			seen = true
			break
		}
	}
	if !seen {
		return false, nil
	}
	usage := errors.New(localPlanUsage)
	if len(args) != 2 || args[0] != "--local-plan" {
		return true, usage
	}
	var model, note string
	ref := consoleProviderRef(args[1])
	switch ref {
	case consoleLlamaCPP:
		model, note = "reviewed-alias", "llama.cpp: use a preloaded model with an explicit alias."
	case consoleOllama:
		model, note = "reviewed-model:pinned-tag", "Ollama: disable cloud access. Use an exact installed name:tag, not latest."
	case consoleLMStudio:
		model, note = "reviewed-alias", "LM Studio: disable auto-loading and downloads. Use the loaded model ID."
	case consoleMLXLM:
		model, note = "default_model", "MLX-LM (experimental): pin the startup weights. The alias is not proof of model identity."
	default:
		return true, usage
	}
	confirmation := ""
	if ref != consoleLlamaCPP {
		confirmation = "#|         confirm_isolated_runtime: false\n# Set that flag to true only after independently verifying isolation.\n"
	}
	_, err := fmt.Fprintf(out, "# Local advisory plan: %s\n"+
		"# No changes. Settings not read; connection not tested. No model started.\n"+
		"# Use an isolated, trusted loopback listener with outbound access blocked.\n"+
		"# %s\n"+
		"# Example only. Review the port and model; merge one profile into your existing settings.\n"+
		"#| modules:\n"+
		"#|   ai_analysis_engine:\n"+
		"#|     enabled: false\n"+
		"#|     settings:\n"+
		"#|       %s:\n"+
		"#|         endpoint: \"http://127.0.0.1:9931\"\n"+
		"#|         model: %q\n%s"+
		"# Enable only after review. Advisory only; no cloud fallback in local mode.\n"+
		"# See docs/local-advisory.md before a separately approved restart.\n",
		ref, note, ref, model, confirmation)
	return true, err
}
