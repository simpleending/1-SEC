package main

import (
	"strings"
	"testing"
)

// What alert exceptions and the search added to the completions.
func beforeDailyUseCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {"ignore exceptions ", "--for --reason --match --range --critical --accept-risk --ignored --since --until --ip --user --type --text ", `        events)
            COMPREPLY=( $(compgen -W "search --input --since --until --ip --user --module --type --severity --text --limit --before --format --output" -- "${cur}") )
            return 0
            ;;
`},
		"zsh": {"'ignore:Keep alerts like one quiet for a time' 'exceptions:List or remove exceptions' ", `                events)
                    local -a event_cmds
                    event_cmds=('search:Look through stored events')
                    _describe 'subcommand' event_cmds
                    ;;
`},
		"fish": {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a ignore -d 'Keep alerts like one quiet for a time'\n", "complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a exceptions -d 'List or remove exceptions'\n", "complete -c 1sec -n 'contains -- (__fish_nth_token 1) events' -a search -d 'Look through stored events'\n"},
		"powershell": {"'ignore', 'exceptions', ", `            'events' {
                @('search') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}

func beforeDailyUseHelp(t *testing.T, topic, out string) string {
	t.Helper()
	// without removes the part from start up to end and checks that it names
	// each of these once.
	without := func(start, end string, names ...string) {
		t.Helper()
		before, rest, ok := strings.Cut(out, start)
		block, after, found := strings.Cut(rest, end)
		if !ok || !found {
			t.Fatalf("%s help: %q is missing", topic, start)
		}
		for _, name := range names {
			if strings.Count(start+block, "\n  "+name+" ") != 1 {
				t.Errorf("%s help: %s is not there once", topic, name)
			}
		}
		out = before + end + after
	}
	switch topic {
	case "alerts":
		without("  --ignored    ", "\nThe newest alerts of the last 30 days", "--since, --until", "--ip", "--user", "--type", "--text", "--before",
			"ignore <id>", "exceptions  ", "exceptions remove <ex-id>", "--for", "--reason", "--by", "--match", "--range", "--critical", "--accept-risk")
		out = withoutOnce(t, out, "  1sec alerts ignore abc-123-def --for 30d --reason \"nightly backup\"\n")
		out = withoutOnce(t, out, "  1sec alerts --since 7d --ip 192.0.2.7 --text \"sign-in\"\n")
	case "events":
		out = withoutOnce(t, out, ", or look through the stored ones")
		without("\nEVENTS SEARCH\n", "\nEXAMPLES\n", "--since, --until", "--ip", "--user", "--module, --type", "--severity", "--text", "--limit", "--before", "--output")
		out = withoutOnce(t, out, "  1sec events search --since 24h --user alice\n  1sec events search --ip 192.0.2.0/24 --type login_failure --limit 200\n")
	case "export":
		out = strings.Replace(out, "Event JSON/CSV needs a full key or the analyst role, and gives at most 1000 events.\nFor more events or a filter, use 1sec events search.\n",
			"Event JSON/CSV requires an authorized compatible GET reader.\nThe bundled events endpoint only accepts submissions.\n", 1)
	}
	return out
}
