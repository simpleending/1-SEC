package main

import "testing"

// beforeDeviceCompletions removes what the command devices added, each exactly once.
func beforeDeviceCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {`    if [[ "${COMP_WORDS[1]}" == devices && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "list show accept forget export --json --format --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
`, "devices "},
		"zsh": {`        'devices:See the devices on your network'
`, `                devices)
                    _arguments '2:action:(list show accept forget export)' '--json' '--format:format:(table json)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a devices -d 'See the devices on your network'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) devices' -xa 'list show accept forget export'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) devices' -l json
`},
		"powershell": {`        'devices' = 'See the devices on your network'
`, `            'devices' {
                @('list', 'show', 'accept', 'forget', 'export', '--json', '--format', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
