package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanSecretsCommand(t *testing.T) {
	// Made from parts, so that no scanner takes this file for a leak.
	secret := "Tr4-" + "nd0mQz8w"
	dir := scanFiles(t, map[string]string{"app.yml": "db:\n  password: " + secret + "\n", "ok.txt": "fine"})
	clean := scanFiles(t, map[string]string{"ok.txt": "fine"})
	known := filepath.Join(t.TempDir(), "known.txt")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{dir}, scanFound},
		{[]string{dir, "--fail-on", "high"}, scanClean},
		{[]string{dir, "--exclude", "app.yml"}, scanClean},
		{[]string{clean}, scanClean},
		{[]string{dir, "--write-known-findings", known, "--reason", "test data"}, scanClean},
		{[]string{dir, "--known-findings", known}, scanClean},
	} {
		for _, format := range []string{"table", "json", "sarif"} {
			if format != "table" && len(c.args) == 5 {
				continue
			}
			var out, notes bytes.Buffer
			code, err := scanSecrets(append([]string{"--format", format}, c.args...), &out, &notes)
			if err != nil || code != c.want {
				t.Errorf("%q as %s: %d %v\n%s", c.args, format, code, err, out.String())
			}
			if strings.Contains(out.String()+notes.String(), "nd0m") {
				t.Errorf("%q as %s shows the secret", c.args, format)
			}
			if strings.HasPrefix(format, "j") && !json.Valid(out.Bytes()) {
				t.Error("no valid JSON")
			}
		}
	}
	if data, _ := os.ReadFile(known); !strings.Contains(string(data), "test data") || strings.Contains(string(data), "nd0m") {
		t.Errorf("%s", data)
	}
	for _, args := range [][]string{{}, {dir, "--staged", "--history"}, {dir, "--history"}, {dir, "--staged"}, {dir, "--install-hook"}, {dir, "--write-known-findings", known}, {dir, "--known-findings", dir}, {dir, "--fail-on", "x"}} {
		if code, err := scanSecrets(args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || code != 1 {
			t.Errorf("%q gave %d", args, code)
		} else if strings.Contains(err.Error(), "nd0m") {
			t.Error("an error shows the secret")
		}
	}
}
