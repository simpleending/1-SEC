package main

import (
	"strings"
	"testing"
)

// beforeHostCompletions removes what blocking by hand added, each exactly once.
func beforeHostCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	change := map[string][2]string{
		"bash":       {"history block undo", "history undo"},
		"zsh":        {" 'block:Block an address or an IPv4 range'", ""},
		"fish":       {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a block -d 'Block an address or an IPv4 range'\n", ""},
		"powershell": {"'history', 'block', 'undo'", "'history', 'undo'"},
	}[shell]
	if strings.Count(out, change[0]) != 1 {
		t.Fatalf("%s: enforce block must appear exactly once", shell)
	}
	return strings.Replace(out, change[0], change[1], 1)
}
