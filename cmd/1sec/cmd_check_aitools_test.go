package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/aitools"
)

func TestAIToolsReport(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"mcp.json":        `{"mcpServers":{"files\u001b[2J":{"command":"npx","args":["-y","files"],"env":{"API_KEY":"SECRET"}},"web":{"url":"https://mcp.example/?key=SECRET","disabled":true}}}`,
		"cli-config.json": `{broken`,
	} {
		if err := os.WriteFile(filepath.Join(home, ".cursor", name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	skill := filepath.Join(home, ".cursor", "skills", "tidy")
	if err := os.MkdirAll(skill, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skill, "SKILL.md"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := aitools.Scan(aitools.Env{OS: "linux", Home: home, Root: t.TempDir()})
	var out bytes.Buffer
	writeAITools(&out, FormatTable, r, false)
	for _, want := range []string{"Cursor", "npx files", "https://mcp.example/", "(off)", "API_KEY", "cli-config.json (not valid JSON)", "tidy", "0 high, 2 medium, 1 low, 1 files not read"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "SECRET") || strings.Contains(out.String(), "[2J\x1b") || strings.Contains(out.String(), "\x1b[2J") {
		t.Error(out.String())
	}
	out.Reset()
	writeAITools(&out, FormatJSON, r, false)
	var back struct {
		Servers []aitools.Server `json:"servers"`
		Summary map[string]int   `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || len(back.Servers) != 2 || back.Summary["medium"] != 2 || strings.Contains(out.String(), "SECRET") {
		t.Error(err, out.String())
	}
	out.Reset()
	writeAITools(&out, FormatTable, aitools.Scan(aitools.Env{OS: "linux", Home: t.TempDir(), Root: t.TempDir()}), false)
	if !strings.Contains(out.String(), "No settings file found") {
		t.Error(out.String())
	}
}
