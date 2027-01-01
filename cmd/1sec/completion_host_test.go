package main

import (
	"strings"
	"testing"
)

// beforeHostCompletions removes what blocking by hand and the command isolate
// added, each exactly once.
func beforeHostCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	change := map[string][2]string{
		"bash":       {"history block undo", "history undo"},
		"zsh":        {" 'block:Block an address or an IPv4 range'", ""},
		"fish":       {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a block -d 'Block an address or an IPv4 range'\n", ""},
		"powershell": {"'history', 'block', 'undo'", "'history', 'undo'"},
	}[shell]
	if strings.Count(out, change[0]) != 1 {
		t.Fatalf("%s: enforce block must appear exactly once", shell)
	}
	out = strings.Replace(out, change[0], change[1], 1)
	for _, addition := range map[string][]string{
		"bash": {`    if [[ "${COMP_WORDS[1]}" == isolate && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "status end --for --at-machine --from --yes --config" -- "${cur}") )
        return 0
    fi
`, "isolate "},
		"zsh": {"        'isolate:Cut this computer off the network'\n", `                isolate)
                    _arguments '2:action:(status end)' '--for:time:(30m 1h 4h 24h)' '--at-machine' '--from:address:' '--yes' '--config:file:_files'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a isolate -d 'Cut this computer off the network'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -xa 'status end'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l for -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l at-machine
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l from -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l yes
`},
		"powershell": {"        'isolate' = 'Cut this computer off the network'\n", `            'isolate' {
                @('status', 'end', '--for', '--at-machine', '--from', '--yes', '--config') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`},
	}[shell] {
		out = withoutOnce(t, out, addition)
	}
	return out
}
