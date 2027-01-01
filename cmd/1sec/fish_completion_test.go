package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Fish combines every matching rule. Checking each option declaration in
// isolation misses global flags and argument values mistaken for commands.
func TestFishCompletionContext(t *testing.T) {
	fish, err := exec.LookPath("fish")
	if err != nil {
		t.Skip("requires Fish for interactive completion results")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "1sec.fish"), []byte(fishCompletions()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sample-dir"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.yaml"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	suggestions := func(line string) []string {
		t.Helper()
		// complete -C queries the line as text. No 1sec process is involved.
		cmd := exec.CommandContext(t.Context(), fish, "--no-config", "-c",
			`source ./1sec.fish; or exit 1; complete -C "$argv[1]"`, line)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "TERM=dumb", "PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", line, err, out)
		}
		var got []string
		for row := range strings.Lines(string(out)) {
			value, _, _ := strings.Cut(strings.TrimSpace(row), "\t")
			got = append(got, value)
		}
		slices.Sort(got)
		return got
	}
	for line, want := range map[string]string{
		"1sec update --":                      "--format --help --json --remind",
		"1sec update --remind ":               "off on",
		"1sec update --format ":               "json",
		"1sec update --format=":               "--format=json",
		"1sec update --json --":               "--format --help --json",
		"1sec update --remind=off --":         "--help --remind",
		"1sec uninstall --":                   "--apply --archive-dir --binary-only --confirm --help --keep-data",
		"1sec uninstall --archive-dir sample": "sample-dir/",
		"1sec dashboard --config sample":      "sample-dir/ sample.yaml",
		"1sec dashboard --query ":             "",
		"1sec scan --list sample":             "sample-dir/ sample.yaml",
		"1sec scan --formats ":                "",
	} {
		if got := suggestions(line); !slices.Equal(got, strings.Fields(want)) {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
	plain := suggestions("1sec dashboard --")
	if !slices.Contains(plain, "--query") || slices.Contains(plain, "--format") {
		t.Errorf("unexpected dashboard options %q", plain)
	}
	for _, word := range []string{"update", "export", "uninstall", "exposure"} {
		if got := suggestions("1sec dashboard --query " + word + " --"); !slices.Equal(got, plain) {
			t.Errorf("query %q changed dashboard suggestions: %q", word, got)
		}
	}
}
