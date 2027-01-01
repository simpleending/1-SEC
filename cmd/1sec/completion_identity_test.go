package main

import (
	"strings"
	"testing"
)

// beforeIdentityCompletions takes out the account checks and "alerts people".
func beforeIdentityCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, added := range map[string][]string{
		"bash": {"--accounts --staff --passwords ", "--staff|--passwords|", "people computers "},
		"zsh":  {"'--accounts' '--staff:file:_files' '--passwords:file:_files' "},
		"fish": {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l accounts -d 'List the accounts to review'\n" +
			"complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l staff -r\n" +
			"complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l passwords -r\n"},
		"powershell": {"'--accounts', '--staff', '--passwords', "},
	}[shell] {
		out = withoutOnce(t, out, added)
	}
	if shell == "bash" || shell == "zsh" {
		out = strings.Replace(out, "table json csv sarif", "table json sarif", 1) // the first one belongs to check
	}
	return out
}
