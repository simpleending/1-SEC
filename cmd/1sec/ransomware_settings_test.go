package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestValidateReadsTheRansomwareSettings(t *testing.T) {
	dir := t.TempDir()
	good := map[string]any{
		"watch_documents": []any{dir}, "stop_program": true, "share_clients_allowed": []any{"10.0.0.9"}, "block_share_clients": false,
		"backups": []any{map[string]any{"name": "nas", "from": "folder", "path": dir}}, "backup_state_file": filepath.Join(dir, "state.json"),
	}
	cfg := core.DefaultConfig()
	cfg.Modules["ransomware"] = core.ModuleConfig{Enabled: true, Settings: good}
	if issues, warnings := moduleConfigIssues(cfg), unknownModuleSettings(cfg); len(issues)+len(warnings) != 0 {
		t.Fatal(issues, warnings)
	}
	for key, bad := range map[string]any{
		"watch_documents": []any{"absent"}, "stop_program": "yes", "share_clients_allowed": []any{"0.0.0.0/0"}, "backups": []any{map[string]any{"name": "nas"}},
	} {
		settings := map[string]any{}
		for k, v := range good {
			settings[k] = v
		}
		settings[key] = bad
		cfg.Modules["ransomware"] = core.ModuleConfig{Enabled: true, Settings: settings}
		if issues := moduleConfigIssues(cfg); len(issues) != 1 || !strings.Contains(issues[0], key) {
			t.Errorf("%s: %v", key, issues)
		}
	}
	// A disk can be unplugged, so a missing folder is named and no reason to stop.
	cfg.Modules["ransomware"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"watch_documents": []any{filepath.Join(dir, "absent")}, "canary_dirs": []any{dir}}}
	warnings, issues := validateCLIConfig(cfg)
	if text := strings.Join(warnings, "\n"); len(moduleConfigIssues(cfg)) != 0 || strings.Count(text, "is not watched") != 1 || !strings.Contains(text, "it is not there") {
		t.Errorf("a missing folder: %v, %v", warnings, issues)
	}
}
