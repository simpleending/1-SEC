package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcceptedFindingsInTheSettings(t *testing.T) {
	load := func(source, entries string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		text := "collectors:\n  enabled: true\n  sources:\n    - type: " + source + "\n      log_path: us-east-1\n  accepted_findings:\n" + entries
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err == nil {
			err = cfg.Collectors.Validate()
		}
		return cfg, err
	}
	entry := func(finding, resource, reason, until string) string {
		return "    - {finding: " + finding + ", resource: " + resource + ", reason: " + reason + ", until: " + until + "}\n"
	}
	good := entry("open_ingress", "sg-0a/22", "jump host for the night team", "2027-06-30")
	cfg, err := load("aws_posture", good+entry("guardduty_off", "us-east-1", "we use another product", `"2020-01-01"`))
	if err != nil || len(cfg.Collectors.AcceptedFindings) != 2 || cfg.Collectors.AcceptedFindings[0].Until != "2027-06-30" {
		t.Fatalf("%v %+v", err, cfg)
	}
	for name, tc := range map[string]struct{ source, entries, want string }{
		"unknown finding":   {"aws_posture", entry("open_ports", "sg-0a", "because", "2027-06-30"), "finding"},
		"no resource":       {"aws_posture", entry("open_ingress", `""`, "because", "2027-06-30"), "resource"},
		"pattern":           {"aws_posture", entry("open_ingress", `"sg-*"`, "because", "2027-06-30"), "pattern"},
		"no reason":         {"aws_posture", entry("open_ingress", "sg-0a/22", `""`, "2027-06-30"), "reason"},
		"no end":            {"aws_posture", "    - {finding: open_ingress, resource: sg-0a/22, reason: because}\n", "until"},
		"no such day":       {"aws_posture", entry("open_ingress", "sg-0a/22", "because", "2027-02-30"), "until"},
		"other date form":   {"aws_posture", entry("open_ingress", "sg-0a/22", "because", "30.06.2027"), "until"},
		"twice":             {"aws_posture", good + good, "repeats"},
		"misspelled field":  {"aws_posture", "    - {finding: open_ingress, ressource: sg-0a/22, reason: because, until: 2027-06-30}\n", "ressource"},
		"no account to ask": {"nginx", good, "aws_posture"},
		"far too many":      {"aws_posture", strings.Repeat(good, maxAcceptedFindings+1), "more than"},
	} {
		if _, err := load(tc.source, tc.entries); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnusedRightsIsOnlyForAWS(t *testing.T) {
	for kind, good := range map[string]bool{"aws_posture": true, "okta": false, "nginx": false, "aws_s3": false} {
		source := CollectorConfig{Type: kind, LogPath: "us-east-1", UnusedRights: true}
		err := CollectorsConfig{Enabled: true, Sources: []CollectorConfig{source}}.Validate()
		if (err == nil) != good || !good && !strings.Contains(err.Error(), "unused_rights") {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
