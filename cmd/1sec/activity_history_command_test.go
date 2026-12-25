//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"github.com/1sec-project/1sec/internal/activityhistory"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Launch independent CLI processes against the same private test directory.
// The fixture is the real activity JSON serializer, not a mock server or a host.
func TestHistoryCLIRealSuppliedSummaryAndRestart(t *testing.T) {
	if os.Getenv("ONESEC_TEST_ACTIVITY_HISTORY") == "child" {
		cmdCorrelator([]string{"history", os.Getenv("ONESEC_TEST_ACTIVITY_OP"), os.Getenv("ONESEC_TEST_ACTIVITY_DIR")})
		os.Exit(0)
	}
	c := core.NewThreatCorrelator(zerolog.Nop(), nil, nil)
	for _, kind := range []string{"api_request", "network_flow"} {
		e := core.NewSecurityEvent("calendar", kind, core.SeverityInfo, "fictional-private-text")
		e.Details = map[string]any{"tenant_id": "fictional-tenant", "host_id": "fictional-host", "workload_id": "fictional-calendar", "request_id": "fictional-request"}
		c.Observe(e)
	}
	input, e := json.Marshal(c.Status())
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for _, op := range []string{"save", "show"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHistoryCLIRealSuppliedSummaryAndRestart$")
		cmd.Env = append(os.Environ(), "ONESEC_TEST_ACTIVITY_HISTORY=child", "ONESEC_TEST_ACTIVITY_DIR="+dir, "ONESEC_TEST_ACTIVITY_OP="+op)
		if op == "save" {
			cmd.Stdin = bytes.NewReader(input)
		}
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatal(op, e, string(out))
		}
		if op == "show" && (!json.Valid(out) || !strings.Contains(string(out), `"unverified_relationship"`) || strings.Contains(string(out), "fictional") || strings.Contains(string(out), "alert_ids")) {
			t.Fatal(string(out))
		}
	}
}

// The old timestamp is synthetic; do not adjust the host clock or read a
// running engine. Exercise the CLI's real nonzero status and stderr path.
func TestHistoryCLIExpiryIsUnavailable(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	const report = `{"activity":{"retained":0,"retained_relationship_conflicts":0,"total_groups":0,"groups":[]}}`
	var ignored bytes.Buffer
	old := time.Now().Add(-25 * time.Hour)
	if e := activityhistory.Run([]string{"save", dir}, strings.NewReader(report), &ignored, func() time.Time { return old }); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHistoryCLIRealSuppliedSummaryAndRestart$")
		cmd.Env = append(os.Environ(), "ONESEC_TEST_ACTIVITY_HISTORY=child", "ONESEC_TEST_ACTIVITY_DIR="+dir, "ONESEC_TEST_ACTIVITY_OP=show")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if e := cmd.Run(); e == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "no retained historical checkpoint") {
			t.Fatalf("expiry CLI outcome incorrect: %v, stdout=%q, stderr=%q", e, stdout.String(), stderr.String())
		}
	}
	b, e := os.ReadFile(filepath.Join(dir, "onesec-activity-summary-v1.json"))
	if e != nil || string(b) != `{"schema":1,"status":"expired"}` {
		t.Fatal("real CLI failed to record terminal expiry", e)
	}
}

// Confirm the manually supplied report is refused through the real CLI
// subprocess without echoing it or replacing the earlier valid checkpoint.
func TestHistoryCLIAmbiguousReportPreservesCheckpoint(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	const report = `{"activity":{"retained":0,"retained_relationship_conflicts":0,"total_groups":0,"groups":[]}}`
	var ignored bytes.Buffer
	if e := activityhistory.Run([]string{"save", dir}, strings.NewReader(report), &ignored, time.Now); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "onesec-activity-summary-v1.json")
	before, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHistoryCLIRealSuppliedSummaryAndRestart$")
	cmd.Env = append(os.Environ(), "ONESEC_TEST_ACTIVITY_HISTORY=child", "ONESEC_TEST_ACTIVITY_DIR="+dir, "ONESEC_TEST_ACTIVITY_OP=save")
	cmd.Stdin = strings.NewReader(strings.Replace(report, `"retained":0`, `"retained":0,"retained":0`, 1))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if e = cmd.Run(); e == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "incomplete, unsupported or inconsistent activity summary; checkpoint unchanged") {
		t.Fatal("ambiguous report did not produce the expected value-free CLI error")
	}
	after, e := os.ReadFile(p)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("last-good checkpoint changed")
	}
}
