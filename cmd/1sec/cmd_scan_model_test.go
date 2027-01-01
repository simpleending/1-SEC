package main

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeModel(t *testing.T, dir, name, text string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func smallSafetensors() string {
	header := `{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`
	return string(binary.LittleEndian.AppendUint64(nil, uint64(len(header)))) + header + "\x00\x00\x80\x3f"
}

func TestScanModelCommand(t *testing.T) {
	dir := t.TempDir()
	writeModel(t, dir, "model.safetensors", smallSafetensors())
	list := filepath.Join(t.TempDir(), "approved.sha256")

	stdout, stderr, code := runCommand(t, nil, "scan", "model", dir, "--write-list", list)
	if code != 0 || !strings.Contains(stdout, "CLEAN  model.safetensors (safetensors)") {
		t.Fatal(code, stdout, stderr)
	}
	if _, stderr, code = runCommand(t, nil, "scan", "model", dir, "--write-list", list); code != 2 || !strings.Contains(stderr, "exist") {
		t.Fatal("a list was replaced:", code, stderr)
	}
	if stdout, _, code = runCommand(t, nil, "scan", "model", "--list", list, dir); code != 0 || !strings.Contains(stdout, "SAME") {
		t.Fatal(code, stdout)
	}
	if stdout, _, code = runCommand(t, nil, "scan", "model", dir, "--formats", "gguf"); code != 1 || !strings.Contains(stdout, "NOT ALLOWED") {
		t.Fatal(code, stdout)
	}

	writeModel(t, dir, "model.pkl", "\x80\x04cbuiltins\nexec\n\x8c\x0eprint('hello')\x85R.")
	stdout, _, code = runCommand(t, nil, "scan", "model", dir, "--list", list, "--json")
	var result struct {
		Verdict  string
		Files    []struct{ File, Verdict string }
		Compared []struct{ Extra []string }
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 1 || result.Verdict != "dangerous" || len(result.Files) != 2 || result.Compared[0].Extra[0] != "model.pkl" {
		t.Fatal(code, err, stdout)
	}

	own := writeModel(t, t.TempDir(), "own.pkl", "\x80\x04cshop.models\nNet\n)\x81.")
	if stdout, _, code = runCommand(t, nil, "scan", "model", own); code != 3 || !strings.Contains(stdout, "shop.models.Net") {
		t.Fatal(code, stdout)
	}
	for _, args := range [][]string{{}, {"missing-file"}, {dir, dir}, {dir, "--signature", list}, {dir, "--signature", list, "--key", list}, {dir, "--formats", "zip"}, {dir, "--list", own}} {
		if stdout, stderr, code = runCommand(t, nil, append([]string{"scan", "model"}, args...)...); code != 2 || stderr == "" {
			t.Errorf("%q: %d %s", args, code, stdout)
		}
	}
}
