package main

import "testing"

// beforeComplianceCompletions removes what `1sec compliance` and
// `1sec check --host` added, each exactly once.
func beforeComplianceCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {`    if [[ "${COMP_WORDS[1]}" == compliance && COMP_CWORD -gt 1 ]]; then
        case "${prev}" in
            --framework) COMPREPLY=( $(compgen -W "pci hipaa soc2 nist iso27001" -- "${cur}") ); return 0 ;;
            --config) return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--framework --days --json --format --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == check && COMP_CWORD -gt 1 ]]; then
        case "${prev}" in
            --format) COMPREPLY=( $(compgen -W "table json sarif" -- "${cur}") ); return 0 ;;
            --fail-on) COMPREPLY=( $(compgen -W "high medium low" -- "${cur}") ); return 0 ;;
            --files|--kubeconfig|--new-only|--output|--config) COMPREPLY=( $(compgen -f -- "${cur}") ); return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--host --files --cluster --kubeconfig --context --new-only --fail-on --strict --output --json --format --config --profile --updates" -- "${cur}") )
        return 0
    fi
`, "compliance "},
		"zsh": {`        'compliance:Show supporting evidence for a framework'
`, `                compliance)
                    _arguments '--framework:framework:(pci hipaa soc2 nist iso27001)' '--days:value:' '--json' '--format:format:(table json)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                check)
                    _arguments '--host' '--files:folder:_files' '--cluster' '--kubeconfig:file:_files' '--context:value:' '--new-only:file:_files' '--fail-on:severity:(high medium low)' '--strict' '--output:file:_files' '--json' '--format:format:(table json sarif)' '--config:file:_files' '--profile:value:' '--updates'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a compliance -d 'Supporting evidence for a framework'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) compliance' -l framework -xa 'pci hipaa soc2 nist iso27001'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) compliance' -l days -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) compliance' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l host -d 'Check the settings of this computer'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l files -r -F -d 'Check deployment files'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l cluster -d 'Check a running Kubernetes cluster'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l kubeconfig -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l context -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l new-only -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l fail-on -x -a 'high medium low'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l strict
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l output -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l updates
`},
		"powershell": {`        'compliance' = 'Supporting evidence for a framework'
`, `            'compliance' {
                $options = @('--framework', '--days', '--json', '--format', '--config', '--profile', '--host', '--port', '--api-key', '--timeout')
                $prev = if ($wordToComplete) { $elements[-2].Value } else { $elements[-1].Value }
                if ($prev -eq '--framework') { $options = @('pci', 'hipaa', 'soc2', 'nist', 'iso27001') }
                $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'check' {
                @('--host', '--files', '--cluster', '--kubeconfig', '--context', '--new-only', '--fail-on', '--strict', '--output', '--json', '--format', '--config', '--profile', '--updates') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
