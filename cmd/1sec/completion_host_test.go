package main

import (
	"strings"
	"testing"
)

// beforeHostCompletions removes what blocking by hand, usb, isolate and restore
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
		"bash": {`    if [[ "${COMP_WORDS[1]}" == restore && COMP_CWORD -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "list preview copy" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == restore && COMP_CWORD -gt 2 ]]; then
        if [[ "${cur}" != -* ]]; then COMPREPLY=( $(compgen -d -- "${cur}") ); return 0; fi
        COMPREPLY=( $(compgen -W "--copy --before --alert --to --with --repo --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
`, `    if [[ "${COMP_WORDS[1]}" == isolate && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "status end --for --at-machine --from --yes --config" -- "${cur}") )
        return 0
    fi
`, "isolate restore ", `    if [[ "${COMP_WORDS[1]}" == usb && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "status block allow --yes --config" -- "${cur}") )
        return 0
    fi
`, "usb "},
		"zsh": {"        'usb:Block new USB storage on Linux'\n", `                usb)
                    _arguments '2:action:(status block allow)' '--yes' '--config:file:_files'
                    ;;
`, "        'restore:Get files back from copies'\n", `                restore)
                    _arguments '2:action:(list preview copy)' '3:folder:_directories' '--copy:ID:' '--before:time:' '--alert:ID:' '--to:folder:_directories' '--with:program:(restic borg)' '--repo:place:' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
`, "        'isolate:Cut this computer off the network'\n", `                isolate)
                    _arguments '2:action:(status end)' '--for:time:(30m 1h 4h 24h)' '--at-machine' '--from:address:' '--yes' '--config:file:_files'
                    ;;
`},
		"fish": {`complete -c 1sec -n '__fish_use_subcommand' -a usb -d 'Block new USB storage on Linux'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) usb' -xa 'status block allow'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) usb' -l yes
`, `complete -c 1sec -n '__fish_use_subcommand' -a restore -d 'Get files back from copies'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore; and test (count (commandline -opc)) -eq 2' -xa 'list preview copy'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l copy -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l before -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l alert -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l to -xa '(__fish_complete_directories)'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l with -xa 'restic borg'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l repo -x
`, `complete -c 1sec -n '__fish_use_subcommand' -a isolate -d 'Cut this computer off the network'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -xa 'status end'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l for -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l at-machine
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l from -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l yes
`},
		"powershell": {"        'usb' = 'Block new USB storage on Linux'\n", `            'usb' {
                @('status', 'block', 'allow', '--yes', '--config') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`, "        'restore' = 'Get files back from copies'\n", `            'restore' {
                @('list', 'preview', 'copy', '--copy', '--before', '--alert', '--to', '--with', '--repo', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
`, "        'isolate' = 'Cut this computer off the network'\n", `            'isolate' {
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
