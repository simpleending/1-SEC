package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

func TestLocalPlanExamplesMatchEngine(t *testing.T) {
	for _, key := range []string{"llama_cpp", "ollama", "lm_studio", "mlx_lm"} {
		t.Run(key, func(t *testing.T) {
			var b bytes.Buffer
			if handled, err := runLocalSetupPlan([]string{"--local-plan", key}, &b); !handled || err != nil {
				t.Fatalf("local plan failed: %v", err)
			}
			page := b.String()
			for _, want := range []string{"No changes", "not tested", "no cloud fallback", "enabled: false", "docs/local-advisory.md"} {
				if !strings.Contains(page, want) {
					t.Errorf("missing %q", want)
				}
			}
			if strings.Contains(page, "enabled: true") || strings.Contains(page, "confirm_isolated_runtime: true") {
				t.Fatal("example granted opt-in")
			}
			if (key == "mlx_lm") != strings.Contains(page, "experimental") {
				t.Fatal("incorrect experimental label")
			}
			// Every line is inert even if a user redirects this reference.
			var example strings.Builder
			for _, line := range strings.Split(strings.TrimSuffix(page, "\n"), "\n") {
				if !strings.HasPrefix(line, "#") {
					t.Fatal("plan contains uncommented content")
				}
				if value, ok := strings.CutPrefix(line, "#| "); ok {
					example.WriteString(value + "\n")
				}
			}
			cfg, err := decodeRulesOnlyConfig([]byte(example.String()))
			if err != nil || cfg.IsModuleEnabled(aiengine.ModuleName) {
				t.Fatal("sample must decode with the module disabled")
			}
			settings := cfg.GetModuleSettings(aiengine.ModuleName)
			fields, ok := settings[key].(map[string]any)
			if len(settings) != 1 || !ok {
				t.Fatal("sample must select exactly the requested runtime")
			}
			if key != "llama_cpp" {
				if fields["confirm_isolated_runtime"] != false {
					t.Fatal("missing explicit isolation decision")
				}
				if selected, err := aiengine.ValidateLocalAdvisorySettings(settings); !selected || err == nil {
					t.Fatal("unconfirmed runtime did not fail closed")
				}
				// Simulate the separate operator decision on this in-memory example only.
				fields["confirm_isolated_runtime"] = true
			}
			if selected, err := aiengine.ValidateLocalAdvisorySettings(settings); !selected || err != nil {
				t.Fatalf("example diverged from engine selector: %v", err)
			}
			s := testConsole(t)
			consoleType(s, "/providers\r"+key+"\r")
			for _, want := range []string{"1sec setup --local-plan " + key, "Connection: not checked", "Effective model: not reported"} {
				if !strings.Contains(s.doc, want) {
					t.Errorf("provider detail missing %q", want)
				}
			}
			if strings.Contains(s.doc, "not available in this build") {
				t.Fatal("provider detail contradicted engine support")
			}
		})
	}
}

type localPlanWriteFailure struct{ err error }

func (w localPlanWriteFailure) Write([]byte) (int, error) { return 0, w.err }

func TestLocalPlanStrictReadOnly(t *testing.T) {
	const marker = "UNTRUSTED-VALUE"
	for _, args := range [][]string{
		{"--local-plan"}, {"-local-plan", "ollama"}, {"--local-plan=" + marker},
		{"--local-plan", marker}, {"--local-plan", "MLX_LM"}, {"--local-plan", "ollama "},
		{"--local-plan", "openrouter"}, {"--config", "--local-plan"}, {"--", "--local-plan"},
		{"--local-plan", "ollama", "--non-interactive"}, {"--rules-only", "--local-plan", "ollama"},
		{"--local-plan", "ollama", "--local-plan", "ollama"}, {"--plan", "--local-plan", "ollama"},
	} {
		var b bytes.Buffer
		if handled, err := runLocalSetupPlan(args, &b); !handled || err == nil || b.Len() != 0 || strings.Contains(err.Error(), marker) {
			t.Fatalf("ambiguous plan did not stop cleanly: %v", args)
		}
	}
	for _, args := range [][]string{nil, {"--plan"}, {"--rules-only"}, {"--non-interactive"}, {"--ai-only"}} {
		var b bytes.Buffer
		if handled, err := runLocalSetupPlan(args, &b); handled || err != nil || b.Len() != 0 {
			t.Fatal("local plan took over an existing mode")
		}
	}
	writeErr := errors.New("closed")
	if handled, err := runLocalSetupPlan([]string{"--local-plan", "ollama"}, localPlanWriteFailure{writeErr}); !handled || !errors.Is(err, writeErr) {
		t.Fatal("failed write should not fall through to a wizard")
	}
}
