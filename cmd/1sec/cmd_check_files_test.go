package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/1sec-project/1sec/internal/filecheck"
)

const openPod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  automountServiceAccountToken: false\n  hostPID: true # note\n  containers: []\n"

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCheckFilesExitCodes(t *testing.T) {
	good := strings.Replace(openPod, "  hostPID: true # note\n", "", 1)
	far := "module \"far\" {\n  source = \"example/far/aws\"\n}\n"
	bad, fine := writeFiles(t, map[string]string{"a.yaml": openPod}), writeFiles(t, map[string]string{"a.yaml": good, "main.tf": far})
	open := writeFiles(t, map[string]string{"a.yaml": strings.Replace(openPod, "true", "'{{ .Values.pid }}'", 1)})
	broken := writeFiles(t, map[string]string{"a.yaml": good, "b.yaml": "apiVersion: v1\nkind: ["})
	low := writeFiles(t, map[string]string{"a.yaml": strings.Replace(good, "false", "true", 1)})
	for _, c := range []struct {
		name string
		want int
		args []string
	}{
		{"a fail", 1, []string{"--files", bad}},
		{"one file", 1, []string{"--files", filepath.Join(bad, "a.yaml")}},
		{"nothing wrong", 0, []string{"--files", fine}},
		{"strict with a module from elsewhere", 2, []string{"--files", fine, "--strict"}},
		{"unknown", 0, []string{"--files", open}},
		{"strict with unknown", 2, []string{"--files", open, "--strict"}},
		{"a broken file", 2, []string{"--files", broken}},
		{"an empty folder", 2, []string{"--files", t.TempDir()}},
		{"only an empty Terraform source", 2, []string{"--files", writeFiles(t, map[string]string{"main.tf": ""})}},
		{"a fail in Terraform source", 1, []string{"--files", writeFiles(t, map[string]string{"main.tf": "resource \"aws_kms_key\" \"k\" {}\n"})}},
		{"no folder", 2, []string{"--files", filepath.Join(bad, "none")}},
		{"low", 1, []string{"--files", low}},
		{"low is accepted", 0, []string{"--files", low, "--fail-on", "medium"}},
		{"wrong severity", 2, []string{"--files", bad, "--fail-on", "bad"}},
		{"wrong format", 2, []string{"--files", bad, "--format", "xml"}},
		{"with --host", 2, []string{"--files", bad, "--host"}},
		{"empty", 2, []string{"--files", ""}},
		{"saved result missing", 2, []string{"--files", bad, "--new-only", filepath.Join(bad, "none")}},
		{"option without --files", 2, []string{"--strict"}},
		{"both", 2, []string{"--files", bad, "--cluster"}},
		{"cluster option without --cluster", 2, []string{"--files", bad, "--context", "a"}},
		{"kubeconfig missing", 2, []string{"--cluster", "--kubeconfig", filepath.Join(bad, "none")}},
	} {
		if out, errOut, code := runCommand(t, nil, append([]string{"check"}, c.args...)...); code != c.want {
			t.Errorf("%s: exit %d, want %d\n%s%s", c.name, code, c.want, out, errOut)
		}
	}
}

func TestCheckFilesOutput(t *testing.T) {
	dir := writeFiles(t, map[string]string{"a b.yaml": openPod, "main.tf": "module \"far\" {\n  source = \"example/far/aws\"\n}\n", "skip.yaml": strings.Replace(openPod, "# note", "# 1sec:skip k8s-host-pid process monitor", 1)})
	table, _, _ := runCommand(t, nil, "check", "--files", dir)
	for _, want := range []string{"FAIL", "a b.yaml:6", "hostPID is true", "Remove hostPID: true.", "Accepted: process monitor", "module far comes from elsewhere", "Unknown is not a pass"} {
		if !strings.Contains(table, want) {
			t.Errorf("no %q in\n%s", want, table)
		}
	}

	saved := filepath.Join(t.TempDir(), "saved.json")
	if out, _, code := runCommand(t, nil, "check", "--files", dir, "--json", "--output", saved); code != 1 || out != "" {
		t.Errorf("exit %d, printed %q", code, out)
	}
	if out, errOut, code := runCommand(t, nil, "check", "--files", dir, "--new-only", saved); code != 0 || strings.Contains(out, "FAIL") {
		t.Errorf("nothing is new: exit %d\n%s%s", code, out, errOut)
	}
	if err := os.WriteFile(filepath.Join(dir, "c.yaml"), []byte(openPod), 0600); err != nil {
		t.Fatal(err)
	}
	if out, _, code := runCommand(t, nil, "check", "--files", dir, "--new-only", saved); code != 1 || !strings.Contains(out, "c.yaml:6") || strings.Contains(out, "a b.yaml:6") {
		t.Errorf("one file is new: exit %d\n%s", code, out)
	}

	out, _, code := runCommand(t, nil, "check", "--files", dir, "--format", "sarif")
	var report sarifReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || code != 1 {
		t.Fatal(err, code)
	}
	run := report.Runs[0]
	rules := map[string]bool{}
	for _, r := range run.Tool.Driver.Rules {
		rules[r.ID] = true
	}
	var failed, skipped int
	for _, r := range run.Results {
		at := r.Locations[0].Physical
		if !rules[r.RuleID] || at == nil || strings.ContainsAny(at.Artifact.URI, ` \`) || at.Region.StartLine < 1 {
			t.Errorf("%+v", r)
		}
		if len(r.Suppressions) > 0 {
			skipped++
		} else if r.Level == "error" {
			failed++
		}
	}
	if failed != 2 || skipped != 1 || !run.Invocations[0].Successful || len(run.Invocations[0].Notes) != 1 {
		t.Errorf("%d failed, %d skipped, %+v", failed, skipped, run.Invocations)
	}
}

func TestCheckClusterCommand(t *testing.T) {
	var privileged atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, items := map[string]string{"/apis": "APIGroup", "/api/v1/pods": "Pod"}[r.URL.Path], ""
		switch {
		case kind == "": // no right for the others
			w.WriteHeader(http.StatusForbidden)
			return
		case kind == "Pod":
			items = `{"metadata":{"name":"p","namespace":"shop"},"spec":{"containers":[{"name":"c","securityContext":{"privileged":` + fmt.Sprint(privileged.Load()) + `}}]}}`
		}
		_, _ = fmt.Fprintf(w, `{"kind":"%sList","items":[%s]}`, kind, items)
	}))
	defer srv.Close()
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	dir := writeFiles(t, map[string]string{"config": "current-context: small\ncontexts: [{name: small, context: {cluster: c, user: u}}]\nclusters: [{name: c, cluster: {server: '" +
		srv.URL + "', certificate-authority-data: " + ca + "}}]\nusers: [{name: u, user: {token: test-token-for-this-test}}]\n"})
	args := []string{"check", "--cluster", "--kubeconfig", filepath.Join(dir, "config"), "--fail-on", "high"}

	// Nothing bad was seen, but most lists were refused.
	if out, _, code := runCommand(t, nil, args...); code != 2 || !strings.Contains(out, "cluster small") || !strings.Contains(out, "may not read it (403)") {
		t.Errorf("exit %d\n%s", code, out)
	}
	privileged.Store(true)
	out, _, code := runCommand(t, nil, append(args, "--format", "sarif")...)
	var report sarifReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || code != 1 || report.Runs[0].Invocations[0].Successful {
		t.Fatalf("exit %d, %v\n%s", code, err, out)
	}
	for _, r := range report.Runs[0].Results {
		if r.Locations[0].Physical != nil || r.Locations[0].Logical[0].Name == "" {
			t.Errorf("%+v", r)
		}
	}
	if strings.Contains(out, "test-token-for-this-test") || strings.Contains(out, srv.URL) {
		t.Error("the result shows the key or the address")
	}
}

// GitHub Actions takes a line that starts with two colons for an order.
func TestCheckFilesNotesAreNoOrders(t *testing.T) {
	var out strings.Builder
	writeFileCheck(&out, "t", &filecheck.Report{Notes: []filecheck.Note{{File: "::error::x\n::stop-commands::y", Text: "not read"}}})
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "::") {
			t.Errorf("%q", line)
		}
	}
	if !strings.Contains(out.String(), "::error::x") {
		t.Error("the name is missing")
	}
}
