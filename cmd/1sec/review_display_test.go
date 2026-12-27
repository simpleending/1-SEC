package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewDeviceRosterAndClass(t *testing.T) {
	for _, class := range []string{"plc", "medical", "uplink"} {
		t.Run(class, func(t *testing.T) {
			summary := strings.TrimSuffix(sampleExposure, "}") + ",\"asset_total\":2,\"assets\":[{\"id\":\"node-42\",\"state\":\"fresh\",\"open\":1,\"observed_at\":\"2026-12-22T16:00:00Z\"},{\"id\":\"quiet-2\",\"state\":\"not_reported\",\"open\":0}]}"
			page := fmt.Sprintf("{\"state\":\"ready\",\"total\":1,\"limit\":1,\"offset\":0,\"items\":[{\"asset\":\"node-42\",\"device_class\":%q,\"component\":{\"name\":\"paper\"},\"status\":\"affected_no_fix\",\"fix_state\":\"no_known_fix\"}]}", class)
			lines, err := terminalInventory(context.Background(), func(_ context.Context, p string) ([]byte, error) {
				if p == "/api/v1/exposure" {
					return []byte(summary), nil
				}
				return []byte(page), nil
			}, exposurePageOptions{limit: 1}, false)
			if err != nil {
				t.Fatal(err)
			}
			out := strings.Join(lines, "\n")
			if !strings.Contains(out, "quiet-2") || !strings.Contains(out, "Automatic network isolation is refused") || strings.Contains(out, "Move node-42 off") {
				t.Error(out)
			}
		})
	}
}
func TestReviewHelpAndCompletion(t *testing.T) {
	for _, q := range []string{"exposure", "CVE", "vulnerabilities"} {
		out := strings.Join(strings.Fields(finderHelp(q, nil, nil)), " ")
		if !strings.Contains(out, "1sec dashboard --exposure") || !strings.Contains(out, "1sec exposure") {
			t.Error(q, out)
		}
	}
	for name, fn := range map[string]func() string{"bash": bashCompletions, "zsh": zshCompletions, "fish": fishCompletions, "powershell": powershellCompletions} {
		data := fn()
		for _, x := range []string{"uninstall", "--views", "--view", "--exposure", "--action", "--binary-only", "--archive-dir"} {
			if name == "fish" {
				x = strings.Replace(x, "--", "-l ", 1)
			}
			if !strings.Contains(data, x) {
				t.Errorf("%s missing %s", name, x)
			}
		}
	}
}

func TestV071ProfileAndExplicitKeyStayLocal(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(name, home)
	}
	for _, name := range []string{"ONESEC_HOST", "ONESEC_PORT", "ONESEC_API_KEY", "ONESEC_CONFIG", "ONESEC_PROFILE"} {
		t.Setenv(name, "")
	}
	if err := os.MkdirAll(profileDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir(), "paper.yaml"), []byte("server:\n  host: 127.0.0.1\n  port: 19144\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	count := 0
	http.DefaultTransport = releaseTransport(func(r *http.Request) (*http.Response, error) {
		count++
		if r.Method != "GET" || r.URL.String() != "http://127.0.0.1:19144/api/v1/exposure" || r.Header.Get("Authorization") != "Bearer fictional-flag-value" {
			t.Error("wrong profile or flag handling")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{\"state\":\"empty\"}")), Header: make(http.Header)}, nil
	})
	t.Setenv("ONESEC_API_KEY", "fictional-alternate")
	out := legacyStdout(t, func() { cmdExposure([]string{"--profile", "paper", "--api-key", "fictional-flag-value"}) })
	if count != 1 || strings.TrimSpace(out) != "{\"state\":\"empty\"}" {
		t.Fatalf("expected one JSON response, got %d reads", count)
	}
}
func TestV071UnknownClassAndPartialRoster(t *testing.T) {
	base := strings.TrimSuffix(sampleExposure, "}") + ",\"asset_total\":2,\"assets\":[{\"id\":\"node-1\",\"state\":\"fresh\",\"open\":1}]}"
	page := strings.Replace(samplePage, "\"fixed_version\":\"1.1\"", "\"fix_state\":\"no_known_fix\"", 1)
	lines, err := terminalInventory(t.Context(), func(_ context.Context, p string) ([]byte, error) {
		if p == "/api/v1/exposure" {
			return []byte(base), nil
		}
		return []byte(page), nil
	}, exposurePageOptions{limit: 5}, true)
	if err != nil {
		t.Fatal(err)
	}
	out := strings.Join(lines, "\n")
	if !strings.Contains(out, "Devices 1 of 2") || !strings.Contains(out, "Partial roster") || strings.Contains(out, "off the network") {
		t.Fatal(out)
	}
}

func TestV071UninstallReference(t *testing.T) {
	var help strings.Builder
	printUsage(&help)
	if strings.Contains(help.String(), "removes it (Linux)") || strings.Count(help.String(), "uninstall") != 1 {
		t.Error("outdated uninstall summary")
	}
	s := testConsole(t)
	consoleType(s, "/uninstall\r")
	for _, word := range []string{"--archive-dir", "--binary-only", "--keep-data", "--confirm", "--apply"} {
		if !strings.Contains(s.doc, word) {
			t.Error("missing console option", word)
		}
	}
}
