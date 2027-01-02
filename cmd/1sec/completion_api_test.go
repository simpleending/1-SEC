package main

import "testing"

// beforeAPICompletions removes what `1sec api` added, each exactly once.
func beforeAPICompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {`    if [[ "${COMP_WORDS[1]}" == api && COMP_CWORD -gt 1 ]]; then
        if (( COMP_CWORD == 2 )); then
            COMPREPLY=( $(compgen -W "list exceptions check test" -- "${cur}") )
        elif [[ "${COMP_WORDS[2]}" == check && "${cur}" != -* ]]; then
            COMPREPLY=( $(compgen -f -- "${cur}") )
        else
            COMPREPLY=( $(compgen -W "--undeclared --open --strict --json --config --profile --host --port --api-key --timeout" -- "${cur}") )
        fi
        return 0
    fi
`, "api "},
		"zsh": {`        'api:List the routes of your application and check its OpenAPI file'
`, `                api)
                    _arguments '1:action:(list exceptions check test)' '2:file:_files' '--undeclared' '--open' '--strict' '--json' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a api -d 'Routes of your application'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) api' -a 'list exceptions check test'
`},
		"powershell": {`        'api' = 'Routes of your application and its OpenAPI file'
`, `            'api' {
                @('list', 'exceptions', 'check', 'test', '--undeclared', '--open', '--strict', '--json', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
