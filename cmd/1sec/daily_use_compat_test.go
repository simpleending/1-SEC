package main

import (
	"strings"
	"testing"
)

// What alert exceptions and the search added to the completions.
func beforeDailyUseCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash":       {"ignore exceptions ", "--for --reason --match --range --critical --accept-risk --ignored "},
		"zsh":        {"'ignore:Keep alerts like one quiet for a time' 'exceptions:List or remove exceptions' "},
		"fish":       {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a ignore -d 'Keep alerts like one quiet for a time'\n", "complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a exceptions -d 'List or remove exceptions'\n"},
		"powershell": {"'ignore', 'exceptions', "},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}

func beforeDailyUseHelp(t *testing.T, topic, out string) string {
	t.Helper()
	if topic == "alerts" {
		out = withoutOnce(t, out, "  1sec alerts ignore abc-123-def --for 30d --reason \"nightly backup\"\n")
		start, end := "  --ignored    ", "Every exception ends by itself.\n"
		before, rest, ok := strings.Cut(out, start)
		block, after, found := strings.Cut(rest, end)
		if !ok || !found {
			t.Fatal("the help for exceptions is missing")
		}
		for _, name := range []string{"ignore <id>", "exceptions  ", "exceptions remove <ex-id>", "--for", "--reason", "--by", "--match", "--range", "--critical", "--accept-risk"} {
			if strings.Count(block, "\n  "+name+" ") != 1 {
				t.Errorf("%s is not in the help once", name)
			}
		}
		out = before + after
	}
	return out
}
