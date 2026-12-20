package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

var errPresetPathExists = errors.New("existing config was not changed; choose an unused --config path for a dry-run draft")

// Apply an explicit threshold only to drafts whose gate is dedicated to
// quarantine. Other actions and the preset's minimum severities stay intact.
func draftPreset(name, mode string) (*core.PresetBundle, error) {
	bundle := core.GetPresetBundle(name)
	if bundle == nil {
		return nil, fmt.Errorf("unknown preset; choose lax, safe, balanced, strict or vps-agent")
	}
	if mode == "" {
		return bundle, nil
	}
	gate := bundle.ApprovalGate
	if gate == nil || !gate.Enabled || len(gate.RequireApproval) != 1 || gate.RequireApproval[0] != string(core.ActionQuarantineFile) {
		return nil, fmt.Errorf("--quarantine requires a balanced, strict or vps-agent draft")
	}
	switch mode {
	case "review":
		gate.AutoApproveAbove = ""
	case "auto-high":
		gate.AutoApproveAbove = "HIGH"
	case "auto-critical":
		gate.AutoApproveAbove = "CRITICAL"
	default:
		return nil, fmt.Errorf("choose --quarantine review, auto-high or auto-critical")
	}
	return bundle, nil
}

// Generate a new candidate without reading, replacing, or resolving an
// existing config or any values from the process environment.
func generatePresetConfig(path, name string, bundle *core.PresetBundle) error {
	if bundle == nil {
		return fmt.Errorf("unknown preset")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("use a valid new config path")
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return fmt.Errorf("the new config must be in an existing directory")
	}
	path = filepath.Join(dir, filepath.Base(abs))
	if _, err := os.Lstat(path); err == nil {
		return errPresetPathExists
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("could not verify that the new config path is unused")
	}

	enforcement := map[string]any{"enabled": true, "dry_run": true, "preset": name, "policies": bundle.Policies}
	draft := map[string]any{"enforcement": enforcement}
	if bundle.ApprovalGate != nil {
		enforcement["approval_gate"] = bundle.ApprovalGate
	}
	if bundle.Escalation != nil {
		draft["escalation"] = bundle.Escalation
	}
	data, err := yaml.Marshal(draft)
	if err != nil {
		return fmt.Errorf("could not encode dry-run preset draft")
	}
	if err := validatePresetDraft(data); err != nil {
		return err
	}
	return publishPresetDraft(path, data)
}

func validatePresetDraft(data []byte) error {
	// Keep typed and known-field validation, without the runtime loader's
	// environment overlay or unredacted YAML diagnostics.
	var cfg core.Config
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(&cfg); err != nil || d.Decode(new(yaml.Node)) != io.EOF ||
		cfg.Enforcement == nil || !cfg.Enforcement.Enabled || !cfg.Enforcement.GetDryRun() {
		return fmt.Errorf("preset draft failed strict dry-run config validation")
	}
	return nil
}

func publishPresetDraft(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".1sec-preset-*")
	if err != nil {
		return fmt.Errorf("could not stage the preset draft in that directory")
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := core.RestrictPrivatePath(temp.Name(), false); err != nil {
		return fmt.Errorf("could not protect the staged preset draft")
	}
	if _, err := temp.Write(data); err != nil {
		return fmt.Errorf("could not write the staged preset draft")
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("could not sync the staged preset draft")
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("could not close the staged preset draft")
	}
	// Link publishes the fully-written private file without replacing an
	// existing path, including one created after the initial path check.
	// Do not fall back to rename, truncation, or a partially visible copy.
	if err := os.Link(temp.Name(), path); err != nil {
		if os.IsExist(err) {
			return errPresetPathExists
		}
		return fmt.Errorf("could not publish a new config without overwriting; choose an unused path on a local filesystem that supports hard links")
	}
	return nil
}
