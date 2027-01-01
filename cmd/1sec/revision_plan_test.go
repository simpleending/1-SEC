package main

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestRevisionPlanAndKernelConfig(t *testing.T) {
	const root = "modules.data_poisoning.settings.dataset_revision_plans"
	if !privateDatasetSettingKey(root) || !privateDatasetSettingKey(root+".sample.revisions") || privateDatasetSettingKey(root+"_notes") {
		t.Fatal("incorrect private setting boundary")
	}
	cfg := core.DefaultConfig()
	cfg.Modules["runtime_watcher"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"process_monitor": false, "autostart_watch": false, "kernel_process_events": true}}
	if issues := moduleConfigIssues(cfg); len(issues) != 1 || !strings.Contains(issues[0], "process_monitor") {
		t.Fatal(issues)
	}
	cfg.Modules["runtime_watcher"].Settings["process_monitor"] = true
	if issues := moduleConfigIssues(cfg); len(issues) != 0 {
		t.Fatal(issues)
	}
}
