package main

import "testing"

// beforeAgentCompletions removes what the commands for AI agents added, each
// exactly once.
func beforeAgentCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {" --ai-tools --project --all-users", "--project|", "agents agent-hook mcp-gateway ", `    if [[ "${COMP_WORDS[1]}" == agents && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "list show pause resume --session --minutes --reason --json --format --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == agent-hook && COMP_CWORD -gt 1 ]]; then
        case "${prev}" in
            --agent) COMPREPLY=( $(compgen -W "claude-code codex cursor" -- "${cur}") ); return 0 ;;
            --when-unreachable) COMPREPLY=( $(compgen -W "allow refuse" -- "${cur}") ); return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--agent --print --id --enforce --when-unreachable --timeout --host --port --tls" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == mcp-gateway && COMP_CWORD -gt 1 && " ${COMP_WORDS[*]:0:COMP_CWORD} " != *" -- "* ]]; then
        case "${prev}" in
            --planted-orders) COMPREPLY=( $(compgen -W "watch refuse off" -- "${cur}") ); return 0 ;;
            --private-data) COMPREPLY=( $(compgen -W "watch hide refuse off" -- "${cur}") ); return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--name --url --token-env --header-env --allow-tool --allow-new-tools --changes --approve --approve-all --watch --planted-orders --private-data --agent --folder --no-record --no-engine --when-unreachable --timeout --host --port --tls" -- "${cur}") )
        return 0
    fi
`},
		"zsh": {" '--ai-tools' '--project:folder:_files -/' '--all-users'", `        'agents:See and pause AI agents'
        'agent-hook:Hook for Claude Code, Codex and Cursor'
        'mcp-gateway:Start a local MCP server behind a gateway'
`, `                agents)
                    _arguments '2:action:(list show pause resume)' '--session:value:' '--minutes:value:' '--reason:value:' '--json' '--format:format:(table json)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                agent-hook)
                    _arguments '--agent:assistant:(claude-code codex cursor)' '--print' '--id:value:' '--enforce' '--when-unreachable:answer:(allow refuse)' '--timeout:value:' '--host:value:' '--port:value:' '--tls'
                    ;;
                mcp-gateway)
                    _arguments '--name:value:' '--url:address:' '--token-env:variable:' '*--header-env:value:' '*--allow-tool:value:' '--allow-new-tools' '--changes' '*--approve:value:' '--approve-all' '--watch' '--planted-orders:answer:(watch refuse off)' '--private-data:answer:(watch hide refuse off)' '--agent:value:' '--folder:folder:_files -/' '--no-record' '--no-engine' '--when-unreachable:answer:(allow refuse)' '--timeout:value:' '--host:value:' '--port:value:' '--tls'
                    ;;
`},
		"fish": {`complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l ai-tools -d 'List AI assistants and MCP servers'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l project -d 'Also read a project folder' -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l all-users -d 'Also read other users'
`, `complete -c 1sec -n '__fish_use_subcommand' -a agents -d 'See and pause AI agents'
complete -c 1sec -n '__fish_use_subcommand' -a agent-hook -d 'Hook for Claude Code, Codex and Cursor'
complete -c 1sec -n '__fish_use_subcommand' -a mcp-gateway -d 'Start a local MCP server behind a gateway'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agents' -xa 'list show pause resume'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agents' -l session -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agents' -l minutes -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agents' -l reason -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agents' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agent-hook' -l agent -xa 'claude-code codex cursor'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agent-hook' -l print
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agent-hook' -l id -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agent-hook' -l enforce
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agent-hook mcp-gateway' -l when-unreachable -xa 'allow refuse'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) agent-hook mcp-gateway' -l tls
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l name -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l url -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l token-env -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l header-env -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l agent -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l allow-tool -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l allow-new-tools
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l changes
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l approve -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l approve-all
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l watch
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l planted-orders -xa 'watch refuse off'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l private-data -xa 'watch hide refuse off'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l folder -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l no-record
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp-gateway' -l no-engine
`},
		"powershell": {", '--ai-tools', '--project', '--all-users'", `        'agents' = 'See and pause AI agents'
        'agent-hook' = 'Hook for Claude Code, Codex and Cursor'
        'mcp-gateway' = 'Start a local MCP server behind a gateway'
`, `            'agents' {
                @('list', 'show', 'pause', 'resume', '--session', '--minutes', '--reason', '--json', '--format', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'agent-hook' {
                @('--agent', '--print', '--id', '--enforce', '--when-unreachable', '--timeout', '--host', '--port', '--tls') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'mcp-gateway' {
                @('--name', '--url', '--token-env', '--header-env', '--allow-tool', '--allow-new-tools', '--changes', '--approve', '--approve-all', '--watch', '--planted-orders', '--private-data', '--agent', '--folder', '--no-record', '--no-engine', '--when-unreachable', '--timeout', '--host', '--port', '--tls') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
