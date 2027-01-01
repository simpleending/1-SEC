package main

import "testing"

// beforeAskCompletions removes what the command ask added, each exactly once.
func beforeAskCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {`    if [[ "${COMP_WORDS[1]}" == ask && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "--show-prompt --limit --json --format --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
`, "ask "},
		"zsh": {`        'ask:Search alerts and events with a question in your own words'
`, `                ask)
                    _arguments '--show-prompt' '--limit:value:' '--json' '--format:format:(table json csv)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a ask -d 'Search alerts and events with a question in your own words'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ask' -l show-prompt
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ask' -l limit -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ask' -l json
`},
		"powershell": {`        'ask' = 'Search alerts and events with a question in your own words'
`, `            'ask' {
                @('--show-prompt', '--limit', '--json', '--format', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
