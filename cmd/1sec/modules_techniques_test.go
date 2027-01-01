package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func beforeTechniqueCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	return withoutOnce(t, out, map[string]string{
		"bash":       "techniques ",
		"zsh":        "'techniques:List the attack techniques that alerts can name' ",
		"fish":       "complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a techniques -d 'Attack techniques that alerts can name'\n",
		"powershell": "'techniques', ",
	}[shell])
}

func TestModulesTechniques(t *testing.T) {
	config := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(config, []byte("modules:\n  ransomware:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runModuleTechniques(append(args, "--config", config), &out); err != nil {
			t.Fatal(args, err)
		}
		return out.String()
	}
	if text := run("--module", "ransomware"); !strings.Contains(text, "T1486") || !strings.Contains(text, "ransomware (off)") || !strings.Contains(text, "are not covered") {
		t.Error(text)
	}
	var layer struct {
		Domain     string
		Techniques []struct{ TechniqueID, Comment, Color string }
	}
	if err := json.Unmarshal([]byte(run("--format", "navigator")), &layer); err != nil || layer.Domain != "enterprise-attack" || len(layer.Techniques) < 80 {
		t.Fatal(err, layer)
	}
	for _, found := range layer.Techniques {
		if found.TechniqueID == "T1561" && found.Color != "#d9d9d9" || !strings.HasPrefix(found.TechniqueID, "T1") {
			t.Error(found)
		}
	}
	// A module that is missing in the table would look as if it covered nothing.
	missing := builtinModuleNames()
	delete(missing, "ai_analysis_engine") // it judges the alerts of the others
	for _, technique := range core.Techniques() {
		if technique.Name == "" {
			t.Error(technique)
		}
		for module := range technique.Modules {
			if !builtinModuleNames()[module] {
				t.Errorf("%s names the unknown module %s", technique.ID, module)
			}
			delete(missing, module)
		}
	}
	if len(missing) > 0 {
		t.Errorf("modules without a technique: %v", missing)
	}
	for _, bad := range [][]string{{"--matrix", "x"}, {"--module", "x"}, {"--format", "x"}, {"--format", "navigator", "--matrix", "atlas"}, {"more"}} {
		if runModuleTechniques(append(bad, "--config", config), &bytes.Buffer{}) == nil {
			t.Error(bad, "was accepted")
		}
	}
}
