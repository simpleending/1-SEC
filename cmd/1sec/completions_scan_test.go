package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// beforeSecondCommands takes the lines of these commands out again, so that
// the rest can be compared with the published scripts.
func beforeSecondCommands(t *testing.T, shell, out string) string {
	t.Helper()
	block, before := secondCompletions(shell)
	if !strings.Contains(out, block+before) {
		t.Fatalf("%s: the options are missing or misplaced", shell)
	}
	out = withoutOnce(t, out, block)
	if shell == "fish" {
		if strings.Count(out, fishSecondCommands()+"'") != 8 {
			t.Fatal("expected eight server options to leave these commands out")
		}
		out = strings.ReplaceAll(out, fishSecondCommands()+"'", "'")
	}
	return out
}

// The scripts offer exactly the options that the commands take.
func TestSecondCommandOptions(t *testing.T) {
	flags := regexp.MustCompile(`(?m)^  -([a-z-]+)`)
	run := map[string]func([]string, io.Writer, io.Writer) (int, error){"scan project": scanProject, "scan secrets": scanSecrets, "scan image": scanImage, "scan install": scanInstall, "api test": apiTest}
	for _, c := range secondCommands {
		var usage bytes.Buffer
		if f := run[c.first+" "+c.second]; f == nil {
			_ = updateExposureData([]string{"-h"}, &usage)
		} else {
			_, _ = f([]string{"-h"}, io.Discard, &usage)
		}
		if c.first == "service" {
			source, err := os.ReadFile("cmd_service.go")
			if err != nil {
				t.Fatal(err)
			}
			_, body, _ := strings.Cut(string(source), `NewFlagSet("service `+c.second+`"`)
			body, _, _ = strings.Cut(body, "serviceFlags(")
			usage.Reset()
			for _, m := range regexp.MustCompile(`fs\.Bool\("([a-z-]+)"`).FindAllStringSubmatch(body, -1) {
				usage.WriteString("  -" + m[1] + "\n")
			}
		}
		var want, got []string
		for _, m := range flags.FindAllStringSubmatch(usage.String(), -1) {
			want = append(want, m[1])
		}
		for _, o := range c.options {
			name, _, _ := strings.Cut(o, "=")
			got = append(got, name)
		}
		slices.Sort(want)
		slices.Sort(got)
		if len(want) == 0 || !slices.Equal(want, got) {
			t.Errorf("%s %s: completion has %q, the command takes %q", c.first, c.second, got, want)
		}
	}
}

func TestSecondCommandsInBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" { // there "bash" can start a WSL system
		t.Skip("bash is not installed")
	}
	for line, want := range map[string]string{
		"scan ":                              "model dataset wheelhouse project secrets image install",
		"scan project . --fail-on ":          "critical high medium low never",
		"scan project --sb":                  "--sbom --sbom-file",
		"scan image --sbom ":                 "cyclonedx spdx",
		"scan secrets . --st":                "--staged",
		"exposure update --e":                "--ecosystem --epss",
		"exposure update --import ":          "",
		"scan project --allow-licenses MIT,": "",
		"api ":                               "list exceptions check test",
		"api test --m":                       "--max-requests --max-time",
		"api test --url ":                    "",
		"service ":                           "install uninstall start stop status",
		"service install --":                 "--yes --dry-run --no-start --full",
		"service uninstall --p":              "--purge",
		"exposure --exp":                     "--explain",
	} {
		words := append([]string{"1sec"}, strings.Fields(line)...)
		if strings.HasSuffix(line, " ") {
			words = append(words, "")
		}
		cmd := exec.Command(bash, "--norc", "-c", `script=$(cat); eval "$script"; COMP_WORDS=("$@"); COMP_CWORD=$(($#-1)); _1sec_completions; echo "${COMPREPLY[*]}"`, "x")
		cmd.Args = append(cmd.Args, words...)
		cmd.Stdin = strings.NewReader(bashCompletions())
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || got != want {
			t.Errorf("%q gives %q, want %q (%v)", line, got, want, err)
		}
	}
}
