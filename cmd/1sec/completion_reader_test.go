package main

import "testing"

// beforeReaderCompletions removes what 1sec mcp, 1sec incidents and the GitHub
// check added, each exactly once.
func beforeReaderCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {" --github --github-api", `    if [[ "${COMP_WORDS[1]}" == mcp && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "--events --host --port --tls --timeout" -- "${cur}") )
        return 0
    fi
`, `    if [[ "${COMP_WORDS[1]}" == incidents && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "show close reopen --state --limit --json --format --output --note --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
`, "mcp incidents "}, // the words stand last, because the blocks have them too
		"zsh": {`        'incidents:See attack chains with all that belongs to them'
`, `                incidents)
                    _arguments '2:action:(show close reopen)' '--state:state:(open closed)' '--limit:value:' '--json' '--format:format:(table json markdown html)' '--output:file:_files' '--note:value:' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
`, " '--github:repository:' '--github-api:address:'", `        'mcp:Let an AI assistant read alerts'
`, `                mcp)
                    _arguments '--events' '--host:value:' '--port:value:' '--tls' '--timeout:value:'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a incidents -d 'See attack chains with all that belongs to them'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -a 'show close reopen'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l state -x -a 'open closed'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l format -x -a 'table json markdown html'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l output -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l note -x
`, `complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l github -x -d 'Check a GitHub repository'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l github-api -x
`, `complete -c 1sec -n '__fish_use_subcommand' -a mcp -d 'Let an AI assistant read alerts'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp' -l events -d 'Also search the stored events'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp' -l tls
`},
		"powershell": {`        'incidents' = 'See attack chains with all that belongs to them'
`, `            'incidents' {
                @('show', 'close', 'reopen', '--state', '--limit', '--json', '--format', '--output', '--note', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`, " '--github', '--github-api',", `        'mcp' = 'Let an AI assistant read alerts'
`, `            'mcp' {
                @('--events', '--host', '--port', '--tls', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
