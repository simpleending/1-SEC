package main

import "testing"

// beforeAgentCompletions removes what the commands for AI agents added, each
// exactly once.
func beforeAgentCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, addition := range map[string][]string{
		"bash": {" --ai-tools --project --all-users"},
		"zsh":  {" '--ai-tools' '--project:folder:_files -/' '--all-users'"},
		"fish": {`complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l ai-tools -d 'List AI assistants and MCP servers'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l project -d 'Also read a project folder' -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l all-users -d 'Also read other users'
`},
		"powershell": {", '--ai-tools', '--project', '--all-users'"},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
