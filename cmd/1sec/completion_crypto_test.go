package main

import "testing"

// beforeCryptoCompletions removes what the checks of TLS, SSH and keys and the
// two exports added, each exactly once.
func beforeCryptoCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	return withoutOnce(t, out, map[string]string{
		"bash": `    if [[ "${COMP_WORDS[1]}" == check || "${COMP_WORDS[1]}" == export ]]; then
        case "${COMP_WORDS[2]}:${prev}" in
            tls:--starttls) COMPREPLY=( $(compgen -W "smtp imap pop3 postgres" -- "${cur}") ); return 0 ;;
            tls:--ca-file|cbom:--ca-file|cbom:--path|cbom:--output|crypto-plan:--ca-file|crypto-plan:--path|crypto-plan:--output) COMPREPLY=( $(compgen -f -- "${cur}") ); return 0 ;;
        esac
        case "${COMP_WORDS[1]}:${COMP_WORDS[2]}" in
            check:tls) COMPREPLY=( $(compgen -W "--starttls --name --ca-file --expiring-days --format --json" -- "${cur}") ) ;;
            check:ssh) COMPREPLY=( $(compgen -W "--format --json" -- "${cur}") ) ;;
            check:crypto) COMPREPLY=( $(compgen -W "--expiring-days --format --json" -- "${cur}") $(compgen -f -- "${cur}") ) ;;
            export:cbom|export:crypto-plan) COMPREPLY=( $(compgen -W "--tls --ssh --path --no-files --ca-file --rules --format --output" -- "${cur}") ) ;;
        esac
        if (( COMP_CWORD > 2 )) && [[ "${COMP_WORDS[2]}" =~ ^(tls|ssh|crypto|cbom|crypto-plan)$ ]]; then return 0; fi
        COMPREPLY=()
        if (( COMP_CWORD == 2 )) && [[ "${cur}" != -* ]]; then
            [[ "${COMP_WORDS[1]}" == check ]] && COMPREPLY=( $(compgen -W "tls ssh crypto mail media domain directory services" -- "${cur}") )
            [[ "${COMP_WORDS[1]}" == export ]] && COMPREPLY=( $(compgen -W "cbom crypto-plan" -- "${cur}") )
            (( ${#COMPREPLY[@]} )) && return 0
        fi
    fi
`,
		"zsh": `                check|export)
                    if (( CURRENT > 2 )); then
                        case "${words[1]}:${words[2]}" in
                            check:tls) _arguments '--starttls:protocol:(smtp imap pop3 postgres)' '--name:value:' '--ca-file:file:_files' '--expiring-days:value:' '--json' '--format:format:(table json)'; return ;;
                            check:ssh) _arguments '--json' '--format:format:(table json)'; return ;;
                            check:crypto) _arguments '--expiring-days:value:' '--json' '--format:format:(table json)' '*:path:_files'; return ;;
                            export:cbom|export:crypto-plan) _arguments '*--tls:server:' '*--ssh:server:' '*--path:path:_files' '--no-files' '--ca-file:file:_files' '--rules:rules:(nist cnsa2)' '--format:format:(table json)' '--output:file:_files'; return ;;
                        esac
                    elif [[ "${words[1]}" == check ]]; then
                        compadd tls ssh crypto
                    else
                        compadd cbom crypto-plan
                    fi
                    ;|
`,
		"fish": `complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a 'tls ssh crypto'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check; and contains -- (__fish_nth_token 2) tls' -l starttls -xa 'smtp imap pop3 postgres'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check; and contains -- (__fish_nth_token 2) tls' -l name -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check; and contains -- (__fish_nth_token 2) tls' -l ca-file -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check; and contains -- (__fish_nth_token 2) tls crypto' -l expiring-days -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export' -a 'cbom crypto-plan'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export; and contains -- (__fish_nth_token 2) cbom crypto-plan' -l tls -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export; and contains -- (__fish_nth_token 2) cbom crypto-plan' -l ssh -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export; and contains -- (__fish_nth_token 2) cbom crypto-plan' -l path -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export; and contains -- (__fish_nth_token 2) cbom crypto-plan' -l no-files
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export; and contains -- (__fish_nth_token 2) cbom crypto-plan' -l ca-file -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export; and contains -- (__fish_nth_token 2) crypto-plan' -l rules -xa 'nist cnsa2'
`,
		"powershell": `            { $_ -in 'check', 'export' } {
                $second = if ($elements.Count -gt 2) { $elements[2].Value } else { '' }
                $options = switch ("${command}:$second") {
                    'check:tls' { '--starttls', '--name', '--ca-file', '--expiring-days', '--format', '--json' }
                    'check:ssh' { '--format', '--json' }
                    'check:crypto' { '--expiring-days', '--format', '--json' }
                    { $_ -in 'export:cbom', 'export:crypto-plan' } { '--tls', '--ssh', '--path', '--no-files', '--ca-file', '--rules', '--format', '--output' }
                }
                $done = $options -and ($elements.Count -gt 3 -or -not $wordToComplete)
                if (-not $done) { $options = if ($command -eq 'check') { 'tls', 'ssh', 'crypto' } else { 'cbom', 'crypto-plan' } }
                if ($done -or $elements.Count -lt 4) {
                    $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                    }
                }
                if ($done) { return }
            }
`,
	}[shell])
}
