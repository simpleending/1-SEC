package main

import (
	"bytes"
	"encoding/json"
	"github.com/1sec-project/1sec/internal/core"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtectPlanAndDraft(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "auth.log")
	dst := filepath.Join(dir, "plan.yaml")
	if err = os.WriteFile(log, []byte("private fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--profile", "agent", "--json", "--auth-log", log, "--operator", "example", "--source", "192.0.2.8", "--target", "catalog", "--action", "read", "--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "--per-minute", "2"}
	var out bytes.Buffer
	if err = cmdProtect(args, &out); err != nil {
		t.Fatal(err)
	}
	var p protectionPlan
	if err = json.Unmarshal(out.Bytes(), &p); err != nil || p.Written || !p.Scoped || len(p.Selected) != 1 || strings.Contains(out.String(), "private fixture") {
		t.Fatal(out.String(), err)
	}
	args = append(args, "--config", dst)
	if err = cmdProtect(args, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err = cmdProtect(args, io.Discard); err == nil {
		t.Fatal("overwrote draft")
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := decodeRulesOnlyConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enforcement.GetDryRun() || cfg.Cloud.Enabled || !cfg.Collectors.Enabled || cfg.Collectors.Sources[0].LogPath != log {
		t.Fatal("draft drift")
	}
	policy, err := core.NewManagementAccessPolicy(cfg.ManagementAccess)
	if err != nil {
		t.Fatal(err)
	}
	request := core.ManagementAccessRequest{Operator: "example", SourceIP: "192.0.2.8", Target: "catalog", Action: "read", IdentityVerified: true}
	if !policy.Admit(request).Allowed {
		t.Fatal("missing scoped grant")
	}
	request.Action = "write"
	if policy.Admit(request).Allowed {
		t.Fatal("grant mismatch")
	}
	for _, bad := range [][]string{{"--config", dst + ".missing"}, {"--operator", "example"}, {"--auth-log", dir}, {"--auth-log", log, "--web-log", log}, {"--profile", "unknown"}} {
		if cmdProtect(bad, io.Discard) == nil {
			t.Fatal(bad)
		}
	}
}
func TestProtectAgentReviewModes(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{{"", ""}, {"review", ""}, {"auto-critical", "CRITICAL"}, {"auto-high", "HIGH"}} {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "draft.yaml")
		log := filepath.Join(dir, "example.log")
		if err := os.WriteFile(log, nil, 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--config", path, "--profile", "agent", "--preset", "vps-agent", "--auth-log", log}
		if tc.mode != "" {
			args = append(args, "--quarantine", tc.mode)
		}
		if err := cmdProtect(args, io.Discard); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := decodeRulesOnlyConfig(data)
		if err != nil {
			t.Fatal(err)
		}
		gate := cfg.Enforcement.ApprovalGate
		if !cfg.Enforcement.GetDryRun() || !gate.Enabled || gate.AutoApproveAbove != tc.want || len(gate.RequireApproval) != 1 || gate.RequireApproval[0] != "quarantine_file" {
			t.Fatal("draft gate drift", gate)
		}
	}
	if cmdProtect([]string{"--quarantine", "auto-critical"}, io.Discard) == nil {
		t.Fatal("safe preset has no file quarantine")
	}
}
