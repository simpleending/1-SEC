package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// Check the new status options independently, then remove only the exact
// reviewed additions and replay every historical completion checksum.
func beforeV072Completions(t *testing.T, shell, out string) string {
	t.Helper()
	spec := map[string]struct {
		start, digest, window string
		size                  int
	}{
		"bash":       {"    if [[ \"${COMP_WORDS[1]}\" == status && COMP_CWORD -gt 1 ]]; then\n", "760e6bb627c87dff035626b1bf6647d6309a31dea45aae085ef851857fcd65b8", "--expect-input ", 438},
		"zsh":        {"                status)\n", "0178d1c2c90a187d7bebb22a764c769f12f7355eab1f96fa8e8c67cbb7f48059", "'*--expect-input:value:' ", 315},
		"powershell": {"            'status' {\n", "b53cab9d036c861302913a5880e3ae4405176d9221acdbac7bf7ff1d9837fd8e", "'--expect-input', ", 620},
		"fish":       {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l config -r -F\n", "3975eecc127614e40b1fc436d4ef820b0ec1ca99dae6ef72d8a92d5d82626966", "complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l expect-input -x\n", 929},
	}[shell]
	from := strings.Index(out, spec.start)
	if from < 0 || from+spec.size > len(out) {
		t.Fatalf("%s status options missing", shell)
	}
	block := out[from : from+spec.size]
	if fmt.Sprintf("%x", sha256.Sum256([]byte(block))) != spec.digest {
		t.Fatalf("%s status options changed", shell)
	}
	for _, name := range []string{"inputs", "inputs-stdin", "expect-input", "format", "json", "output", "timeout", "api-key", "config", "host", "port", "profile"} {
		if !strings.Contains(block, name) {
			t.Fatal(shell, name)
		}
	}
	out = withoutOnce(t, out, block)
	if shell == "fish" {
		const scope = "dashboard exposure uninstall update status' -l"
		if strings.Count(out, scope) != 8 {
			t.Fatal("expected all global flags to exclude status")
		}
		out = strings.ReplaceAll(out, scope, "dashboard exposure uninstall update' -l")
	}
	return withoutOnce(t, out, spec.window)
}
