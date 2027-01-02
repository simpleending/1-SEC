package main

import "testing"

// beforeAICompletions removes what the command ai added, each exactly once.
func beforeAICompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {`    if [[ "${COMP_WORDS[1]}" == ai && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "connect disconnect ollama openrouter --endpoint --key-file --provider --key-limit --yes --config --profile" -- "${cur}") )
        return 0
    fi
`, "ai "},
		"zsh": {`        'ai:Connect an AI model for a second opinion on chat messages'
`, `                ai)
                    _arguments '2:action:(connect disconnect)' '3:connection:(ollama openrouter)' '4:model:' '--endpoint:address:' '--key-file:file:_files' '--provider:value:' '--key-limit:dollars:' '--yes' '--config:file:_files' '--profile:value:'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a ai -d 'Connect an AI model for a second opinion on chat messages'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -xa 'connect disconnect ollama openrouter'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l endpoint -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l key-file -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l provider -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l key-limit -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l yes
`},
		"powershell": {`        'ai' = 'Connect an AI model for a second opinion on chat messages'
`, `            'ai' {
                @('connect', 'disconnect', 'ollama', 'openrouter', '--endpoint', '--key-file', '--provider', '--key-limit', '--yes', '--config', '--profile') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
