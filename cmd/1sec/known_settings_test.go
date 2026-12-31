package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

func TestUnknownModuleSettings(t *testing.T) {
	cfg := core.DefaultConfig()
	if got := unknownModuleSettings(cfg); len(got) != 0 {
		t.Errorf("the defaults: %q", got)
	}
	for _, c := range []struct{ module, key, want string }{
		{"api_fortress", "api_max_rmp", "did you mean api_max_rpm?"},
		{"runtime_watcher", "usb_wach", "did you mean usb_watch?"},
		{"llm_firewall", "second_opinon", "did you mean second_opinion?"},
		{"quantum_crypto", "colour", "is unknown and does nothing"},
		{"runtime_watcher", "usb_allowed", ""},
	} {
		cfg.Modules = map[string]core.ModuleConfig{c.module: {Enabled: true, Settings: map[string]any{c.key: true}}}
		got := strings.Join(unknownModuleSettings(cfg), "\n")
		if c.want == "" && got != "" || !strings.HasSuffix(got, c.want) {
			t.Errorf("%s.%s: %q", c.module, c.key, got)
		}
	}
	if typingDistance("kitten", "sitting") != 3 || typingDistance("", "abc") != 3 || typingDistance("abc", "abc") != 0 {
		t.Error("the count of typing mistakes is wrong")
	}
}

// A new setting must be added to knownSettings, or people who use it are told
// that it does nothing.
func TestEverySettingIsKnown(t *testing.T) {
	all := map[string]bool{}
	for module, names := range knownSettings {
		if !builtinModuleNames()[module] {
			t.Errorf("%s is no module", module)
		}
		for _, name := range names {
			all[name] = true
		}
	}
	read := regexp.MustCompile(`(?:\bsettings\[|[sS]ettings?\((?:settings|cfg\.GetModuleSettings\(ModuleName\)), )"([a-z_0-9]+)"`)
	_ = filepath.WalkDir("../../internal/modules", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if d.IsDir() && d.Name() == "aiengine" {
			return fs.SkipDir
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, _ := os.ReadFile(path)
		for _, m := range read.FindAllSubmatch(source, -1) {
			if !all[string(m[1])] {
				t.Errorf("%s reads %s", path, m[1])
			}
		}
		return nil
	})

	blocks := regexp.MustCompile("(?ms)^\\s*```ya?ml\\r?\\n(.*?)^\\s*```")
	found := 0
	for _, root := range []string{"../../docs", "../../configs", "../../deploy", "../../README.md"} {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(path)
			texts := [][]byte{data}
			if strings.HasSuffix(path, ".md") {
				texts = nil
				for _, m := range blocks.FindAllSubmatch(data, -1) {
					texts = append(texts, m[1])
				}
			} else if !strings.HasSuffix(path, ".yaml") {
				return nil
			}
			for _, text := range texts {
				var example struct {
					Modules map[string]struct{ Settings map[string]any }
				}
				if yaml.Unmarshal(text, &example) != nil {
					continue
				}
				for module, m := range example.Modules {
					for name := range m.Settings {
						found++
						if module != "ai_analysis_engine" && !slices.Contains(knownSettings[module], name) {
							t.Errorf("%s: %s.%s", path, module, name)
						}
					}
				}
			}
			return nil
		})
	}
	if found < 40 {
		t.Errorf("only %d settings in the examples", found)
	}
}
