package main

// ---------------------------------------------------------------------------
// cmd_completions.go — shell completion scripts
// ---------------------------------------------------------------------------

import (
	"fmt"
	"os"
	"strings"
)

func cmdCompletions(args []string) {
	if len(args) == 0 {
		cmdHelp("completions")
		os.Exit(0)
	}

	shell := strings.ToLower(args[0])
	switch shell {
	case "bash":
		fmt.Print(bashCompletions())
	case "zsh":
		fmt.Print(zshCompletions())
	case "fish":
		fmt.Print(fishCompletions())
	case "powershell", "pwsh":
		fmt.Print(powershellCompletions())
	default:
		errorf("unsupported shell %q — supported: bash, zsh, fish, powershell", shell)
	}
}

func bashCompletions() string {
	return withSecondCommands("bash", `# 1sec bash completions
# Add to ~/.bashrc: source <(1sec completions bash)

_1sec_completions() {
    local cur prev commands
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    commands="up stop status alerts scan modules config check rules service compliance api update uninstall logs events export profile dashboard agent agents agent-hook mcp-gateway mcp incidents devices ask ai protect console init docker correlator threats rust exposure enforce usb isolate restore collect archive audit-collector self-test completions version setup doctor help"

    if [[ "${COMP_WORDS[1]}" == status && COMP_CWORD -gt 1 ]]; then
        case "${prev}" in
            --format) COMPREPLY=( $(compgen -W "table json csv html" -- "${cur}") ); return 0 ;;
            --config|--output) return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--config --host --port --api-key --format --json --output --timeout --profile --inputs --inputs-stdin --by-module --expect-input" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == check || "${COMP_WORDS[1]}" == export ]]; then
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
    if [[ "${COMP_WORDS[1]}" == incidents && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "show explain close reopen assign --show-prompt --state --limit --json --format --output --note --to --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == mcp && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "--events --host --port --tls --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == ask && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "--show-prompt --limit --json --format --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == restore && COMP_CWORD -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "list preview copy" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == restore && COMP_CWORD -gt 2 ]]; then
        if [[ "${cur}" != -* ]]; then COMPREPLY=( $(compgen -d -- "${cur}") ); return 0; fi
        COMPREPLY=( $(compgen -W "--copy --before --alert --to --with --repo --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == ai && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "connect disconnect ollama openrouter --endpoint --key-file --provider --key-limit --yes --config --profile" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == usb && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "status block allow --yes --config" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == isolate && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "status end --for --at-machine --from --yes --config" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == devices && COMP_CWORD -gt 1 ]]; then
        COMPREPLY=( $(compgen -W "list show accept forget export --json --format --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == agents && COMP_CWORD -gt 1 ]]; then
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
    if [[ "${COMP_WORDS[1]}" == compliance && COMP_CWORD -gt 1 ]]; then
        case "${prev}" in
            --framework) COMPREPLY=( $(compgen -W "pci hipaa soc2 nist iso27001" -- "${cur}") ); return 0 ;;
            --config) return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--framework --days --json --format --config --profile --host --port --api-key --timeout" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == check && "${COMP_WORDS[2]}" =~ ^(mail|media|domain|directory|services)$ && COMP_CWORD -gt 2 ]]; then
        case "${cur}" in
            --*) COMPREPLY=( $(compgen -W "--server --selector --no-look-alikes --age --list-names --report --certificates --remember --dns-server --user --ldif --starttls --ca-file --base --ordinary --root --json --format --config" -- "${cur}") ) ;;
            *) COMPREPLY=( $(compgen -f -- "${cur}") ) ;;
        esac
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == check && COMP_CWORD -gt 1 ]]; then
        case "${prev}" in
            --format) COMPREPLY=( $(compgen -W "table json csv html sarif" -- "${cur}") ); return 0 ;;
            --fail-on) COMPREPLY=( $(compgen -W "high medium low" -- "${cur}") ); return 0 ;;
            --files|--staff|--passwords|--project|--kubeconfig|--new-only|--output|--config) COMPREPLY=( $(compgen -f -- "${cur}") ); return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--host --accounts --staff --passwords --files --github --github-api --cluster --aws --ai-tools --project --all-users --kubeconfig --context --new-only --fail-on --strict --output --json --format --config --profile --updates" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == api && COMP_CWORD -gt 1 ]]; then
        if (( COMP_CWORD == 2 )); then
            COMPREPLY=( $(compgen -W "list exceptions check test" -- "${cur}") )
        elif [[ "${COMP_WORDS[2]}" == check && "${cur}" != -* ]]; then
            COMPREPLY=( $(compgen -f -- "${cur}") )
        else
            COMPREPLY=( $(compgen -W "--undeclared --open --strict --json --config --profile --host --port --api-key --timeout" -- "${cur}") )
        fi
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == correlator && "${COMP_WORDS[2]}" == timeline && COMP_CWORD -gt 2 ]]; then
        case "${prev}" in
            --format) COMPREPLY=( $(compgen -W "table json html" -- "${cur}") ); return 0 ;;
            --output) COMPREPLY=( $(compgen -f -- "${cur}") ); return 0 ;;
        esac
        COMPREPLY=( $(compgen -W "--format --json --output" -- "${cur}") )
        return 0
    fi
    if (( COMP_CWORD > 2 )); then
        case "${COMP_WORDS[1]}" in
            dashboard|exposure|uninstall|update)
                case "${prev}" in
                    --remind|--archive-dir|--config) ;;
                    --format) COMPREPLY=( $(compgen -W "json" -- "${cur}") ); return 0 ;;
                    *) prev="${COMP_WORDS[1]}" ;;
                esac
                ;;
        esac
    fi
    case "${prev}" in
        1sec)
            COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )
            return 0
            ;;
        alerts)
            COMPREPLY=( $(compgen -W "ack resolve false-positive ignore exceptions reviews people computers get explain delete clear --show-prompt --note --for --reason --match --range --critical --accept-risk --ignored --since --until --ip --user --type --text --severity --module --status --limit --format --output" -- "${cur}") )
            return 0
            ;;
        events)
            COMPREPLY=( $(compgen -W "search --input --since --until --ip --user --module --type --severity --text --limit --before --format --output" -- "${cur}") )
            return 0
            ;;
        scan)
            COMPREPLY=( $(compgen -f -W "wheelhouse model dataset --module --type --severity --input --wait --wait-timeout --format --profile --json --write-list --list --signature --key --formats --text --label --against --odd-labels --limit" -- "${cur}") )
            return 0
            ;;
        modules)
            COMPREPLY=( $(compgen -W "info evidence techniques enable disable --format --tier" -- "${cur}") )
            return 0
            ;;
        config)
            COMPREPLY=( $(compgen -W "set --validate --format --output" -- "${cur}") )
            return 0
            ;;
        docker)
            COMPREPLY=( $(compgen -W "up down logs status build pull" -- "${cur}") )
            return 0
            ;;
        dashboard)
            COMPREPLY=( $(compgen -W "--expect-input --views --view --exposure --action --api-key --once --full --web --refresh --plain --config --profile --host --port --filter --raw --notify --target --revision --value --reason --days --confirm --asset --status --query --sort --limit --offset" -- "${cur}") )
            return 0
            ;;
        uninstall)
            COMPREPLY=( $(compgen -W "--apply --confirm --binary-only --keep-data --archive-dir" -- "${cur}") )
            return 0
            ;;
        exposure)
            COMPREPLY=( $(compgen -W "--view --asset --status --offset --limit --config --profile --api-key --host --port --explain --revision --allow-public-facts --provider --model" -- "${cur}") )
            return 0
            ;;
        update)
            COMPREPLY=( $(compgen -W "--remind --json --format" -- "${cur}") )
            return 0
            ;;
        --remind)
            COMPREPLY=( $(compgen -W "on off" -- "${cur}") )
            return 0
            ;;
        --archive-dir)
            COMPREPLY=( $(compgen -d -- "${cur}") )
            return 0
            ;;
        protect)
            COMPREPLY=( $(compgen -W "--profile --preset --auth-log --web-log --quarantine --json --config --operator --source --target --action --expires --per-minute --hold-name --hold-seconds --rate-denials" -- "${cur}") )
            return 0
            ;;
        correlator)
            COMPREPLY=( $(compgen -W "history timeline --format --json --profile --timeout" -- "${cur}") )
            return 0
            ;;
        threats)
            COMPREPLY=( $(compgen -W "--format --json --blocked --profile --timeout" -- "${cur}") )
            return 0
            ;;
        rust)
            COMPREPLY=( $(compgen -W "--format --json --profile --timeout" -- "${cur}") )
            return 0
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "${cur}") )
            return 0
            ;;
        export)
            COMPREPLY=( $(compgen -W "--type --format --output --severity --module --limit" -- "${cur}") )
            return 0
            ;;
        profile)
            COMPREPLY=( $(compgen -W "list create show delete use" -- "${cur}") )
            return 0
            ;;
        help)
            COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )
            return 0
            ;;
        enforce)
            COMPREPLY=( $(compgen -W "status policies history block undo enable disable dry-run test preset webhooks approvals batching escalations chains --format" -- "${cur}") )
            return 0
            ;;
        webhooks)
            COMPREPLY=( $(compgen -W "stats dead-letters retry" -- "${cur}") )
            return 0
            ;;
        approvals)
            COMPREPLY=( $(compgen -W "pending approve reject history" -- "${cur}") )
            return 0
            ;;
        chains)
            COMPREPLY=( $(compgen -W "list records" -- "${cur}") )
            return 0
            ;;
        --severity)
            COMPREPLY=( $(compgen -W "INFO LOW MEDIUM HIGH CRITICAL" -- "${cur}") )
            return 0
            ;;
        --format)
            COMPREPLY=( $(compgen -W "table json csv sarif" -- "${cur}") )
            return 0
            ;;
        --module|info|enable|disable)
            local modules="network_guardian api_fortress iot_shield injection_shield supply_chain ransomware auth_fortress deepfake_shield identity_monitor llm_firewall ai_containment data_poisoning quantum_crypto runtime_watcher cloud_posture ai_analysis_engine"
            COMPREPLY=( $(compgen -W "${modules}" -- "${cur}") )
            return 0
            ;;
        --log-level)
            COMPREPLY=( $(compgen -W "debug info warn error" -- "${cur}") )
            return 0
            ;;
        --config|--output|--input|--compose-file|--env-file)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
    esac

    if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--config --api-key --format --profile --output --host --port --timeout --help" -- "${cur}") )
        return 0
    fi
}

complete -F _1sec_completions 1sec
`)
}

func zshCompletions() string {
	return withSecondCommands("zsh", `#compdef 1sec
# 1sec zsh completions
# After compinit in ~/.zshrc: source <(1sec completions zsh)

_1sec() {
    local -a commands
    commands=(
        'up:Start the 1SEC engine with all enabled modules'
        'stop:Gracefully stop a running instance'
        'status:Show status of a running 1SEC instance'
        'alerts:Fetch, acknowledge, resolve, or clear alerts'
        'scan:Submit a payload for on-demand analysis'
        'modules:List, inspect, enable, or disable defense modules'
        'config:Show, validate, or modify configuration'
        'check:Run pre-flight diagnostics'
        'rules:Check your own detection rules'
        'service:Let the system start 1-SEC and keep it running'
        'compliance:Show supporting evidence for a framework'
        'incidents:See attack chains with all that belongs to them'
        'mcp:Let an AI assistant read alerts'
        'api:List the routes of your application and check its OpenAPI file'
        'ask:Search alerts and events with a question in your own words'
        'restore:Get files back from copies'
        'ai:Connect an AI model for a second opinion on chat messages'
        'usb:Block new USB storage on Linux'
        'isolate:Cut this computer off the network'
        'devices:See the devices on your network'
        'agents:See and pause AI agents'
        'agent-hook:Hook for Claude Code, Codex and Cursor'
        'mcp-gateway:Start a local MCP server behind a gateway'
        'update:See if a newer release is available'
        'logs:Fetch recent logs from a running instance'
        'events:Submit events to the bus'
        'export:Export alerts/events in bulk'
        'profile:Manage named configuration profiles'
        'agent:Guide for an AI assistant'
        'protect:Plan local collection and gateway protection'
        'uninstall:Preview removal and keep user data'
        'dashboard:Launch a live TUI dashboard'
        'console:Browse commands and themes offline'
        'init:Generate a starter configuration file'
        'setup:Configure 1SEC'
        'doctor:Check a local setup'
        'docker:Manage the 1SEC Docker deployment'
        'correlator:Inspect the threat correlator state'
        'threats:Query dynamic IP threat scoring'
        'rust:Check Rust sidecar engine status'
        'exposure:Read reported inventory and advisory coverage'
        'enforce:Manage automated threat response'
        'collect:Start reference log collectors'
        'archive:Manage the cold archive'
        'audit-collector:Run a dedicated HTTPS audit receiver'
        'self-test:Check module startup offline'
        'completions:Generate shell completion scripts'
        'version:Print version and build info'
        'help:Show help for a command'
    )

    _arguments -C \
        '1:command:->command' \
        '*::arg:->args'

    case "$state" in
        command)
            _describe 'command' commands
            ;;
        args)
            case "${words[1]}" in
                alerts)
                    local -a alert_cmds
                    alert_cmds=('ack:Acknowledge an alert' 'resolve:Resolve an alert' 'false-positive:Mark as false positive' 'ignore:Keep alerts like one quiet for a time' 'exceptions:List or remove exceptions' 'get:Get alert by ID' 'explain:Ask the connected AI model about an alert' 'delete:Delete an alert' 'clear:Clear all alerts')
                    _describe 'subcommand' alert_cmds
                    ;;
                events)
                    local -a event_cmds
                    event_cmds=('search:Look through stored events')
                    _describe 'subcommand' event_cmds
                    ;;
                modules)
                    local -a mod_cmds
                    mod_cmds=('info:Show module details' 'evidence:Read saved module evidence offline' 'techniques:List the attack techniques that alerts can name' 'enable:Enable a module' 'disable:Disable a module')
                    _describe 'subcommand' mod_cmds
                    ;;
                config)
                    local -a cfg_cmds
                    cfg_cmds=('set:Set a config value')
                    _describe 'subcommand' cfg_cmds
                    ;;
                docker)
                    local -a docker_cmds
                    docker_cmds=('up:Start containers' 'down:Stop containers' 'logs:View logs' 'status:Container status' 'build:Build image' 'pull:Pull image')
                    _describe 'subcommand' docker_cmds
                    ;;
                status)
                    _arguments '--config:file:_files' '--host:value:' '--port:value:' '--api-key:value:' '--format:format:(table json csv html)' '--json' '--output:file:_files' '--timeout:value:' '--profile:value:' '--inputs' '--inputs-stdin' '--by-module' '*--expect-input:value:'
                    ;;
                dashboard)
                    _arguments '*--expect-input:value:' '--views' '--view:value:' '--exposure' '--action:value:' '--api-key:value:' '--once' '--full' '--web' '--refresh:value:' '--plain' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--filter:value:' '--raw' '--notify' '--target:value:' '--revision:value:' '--value:value:' '--reason:value:' '--days:value:' '--confirm' '--asset:value:' '--status:value:' '--query:value:' '--sort:value:' '--limit:value:' '--offset:value:'
                    ;;
                check|export)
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
                incidents)
                    _arguments '2:action:(show explain close reopen assign)' '--show-prompt' '--state:state:(open closed)' '--limit:value:' '--json' '--format:format:(table json markdown html)' '--output:file:_files' '--note:value:' '--to:value:' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                mcp)
                    _arguments '--events' '--host:value:' '--port:value:' '--tls' '--timeout:value:'
                    ;;
                ask)
                    _arguments '--show-prompt' '--limit:value:' '--json' '--format:format:(table json csv)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                restore)
                    _arguments '2:action:(list preview copy)' '3:folder:_directories' '--copy:ID:' '--before:time:' '--alert:ID:' '--to:folder:_directories' '--with:program:(restic borg)' '--repo:place:' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                ai)
                    _arguments '2:action:(connect disconnect)' '3:connection:(ollama openrouter)' '4:model:' '--endpoint:address:' '--key-file:file:_files' '--provider:value:' '--key-limit:dollars:' '--yes' '--config:file:_files' '--profile:value:'
                    ;;
                usb)
                    _arguments '2:action:(status block allow)' '--yes' '--config:file:_files'
                    ;;
                isolate)
                    _arguments '2:action:(status end)' '--for:time:(30m 1h 4h 24h)' '--at-machine' '--from:address:' '--yes' '--config:file:_files'
                    ;;
                devices)
                    _arguments '2:action:(list show accept forget export)' '--json' '--format:format:(table json)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                agents)
                    _arguments '2:action:(list show pause resume)' '--session:value:' '--minutes:value:' '--reason:value:' '--json' '--format:format:(table json)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                agent-hook)
                    _arguments '--agent:assistant:(claude-code codex cursor)' '--print' '--id:value:' '--enforce' '--when-unreachable:answer:(allow refuse)' '--timeout:value:' '--host:value:' '--port:value:' '--tls'
                    ;;
                mcp-gateway)
                    _arguments '--name:value:' '--url:address:' '--token-env:variable:' '*--header-env:value:' '*--allow-tool:value:' '--allow-new-tools' '--changes' '*--approve:value:' '--approve-all' '--watch' '--planted-orders:answer:(watch refuse off)' '--private-data:answer:(watch hide refuse off)' '--agent:value:' '--folder:folder:_files -/' '--no-record' '--no-engine' '--when-unreachable:answer:(allow refuse)' '--timeout:value:' '--host:value:' '--port:value:' '--tls'
                    ;;
                compliance)
                    _arguments '--framework:framework:(pci hipaa soc2 nist iso27001)' '--days:value:' '--json' '--format:format:(table json)' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                api)
                    _arguments '1:action:(list exceptions check test)' '2:file:_files' '--undeclared' '--open' '--strict' '--json' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--api-key:value:' '--timeout:value:'
                    ;;
                scan)
                    local -a scan_cmds
                    scan_cmds=('model:Check model files before you open them' 'dataset:List rows of a dataset to look at' 'wheelhouse:Check Python packages against a list')
                    _describe 'subcommand' scan_cmds
                    _files
                    ;;
                check)
                    (( CURRENT == 2 )) && _values 'one thing' 'mail[Look for fraud in mail files]' 'media[Show what a file says about its origin]' 'domain[Say who can write mail in your name]' 'directory[Check the settings of an Active Directory]' 'services[Check the settings of database and web servers]'
                    (( CURRENT > 2 )) && [[ $words[2] == (mail|media|domain|directory|services) ]] && _arguments '*:file:_files' '--server:value:' '--selector:value:' '--no-look-alikes' '--age' '--list-names' '--report:file:_files' '--certificates' '--remember:file:_files' '--dns-server:value:' '--user:value:' '--ldif:file:_files' '--starttls' '--ca-file:file:_files' '--base:value:' '--ordinary' '--root:folder:_files -/' && return
                    _arguments '--host' '--accounts' '--staff:file:_files' '--passwords:file:_files' '--files:folder:_files' '--github:repository:' '--github-api:address:' '--cluster' '--aws' '--ai-tools' '--project:folder:_files -/' '--all-users' '--kubeconfig:file:_files' '--context:value:' '--new-only:file:_files' '--fail-on:severity:(high medium low)' '--strict' '--output:file:_files' '--json' '--format:format:(table json csv html sarif)' '--config:file:_files' '--profile:value:' '--updates'
                    ;;
                uninstall)
                    _arguments '--apply' '--confirm' '--binary-only' '--keep-data' '--archive-dir:directory:_directories'
                    ;;
                exposure)
                    _arguments '--view:value:' '--asset:value:' '--status:value:' '--offset:value:' '--limit:value:' '--config:file:_files' '--profile:value:' '--api-key:value:' '--host:value:' '--port:value:' '--explain:value:' '--revision:value:' '--allow-public-facts' '--provider:value:' '--model:value:'
                    ;;
                update)
                    _arguments '--remind:setting:(on off)' '--json' '--format:format:(json)'
                    ;;
                protect)
                    _arguments '--profile' '--preset' '--auth-log' '--web-log' '--quarantine' '--json' '--config' '--operator' '--source' '--target' '--action' '--expires' '--per-minute' '--hold-name' '--hold-seconds' '--rate-denials'
                    ;;
                correlator)
                    if [[ "${words[2]}" == timeline && CURRENT -gt 2 ]]; then
                        _arguments '1:mode:(timeline)' '--format[Output format]:format:(table json html)' '--json[Projected timeline]' '--output[New report file]:file:_files'
                        return
                    fi
                    _arguments '1:mode:(history timeline)' '--format[Output format]:format:(table json)' '--json[JSON output]' '--profile[Named profile]:profile:' '--timeout[Request timeout]:timeout:'
                    ;;
                threats)
                    _arguments '--format[Output format]:format:(table json csv)' '--json[JSON output]' '--blocked[Show only blocked IPs]' '--profile[Named profile]:profile:' '--timeout[Request timeout]:timeout:'
                    ;;
                rust)
                    _arguments '--format[Output format]:format:(table json)' '--json[JSON output]' '--profile[Named profile]:profile:' '--timeout[Request timeout]:timeout:'
                    ;;
                export)
                    _arguments '--type[Export type]:type:(alerts events)' '--format[Output format]:format:(json csv sarif)'
                    ;;
                profile)
                    local -a prof_cmds
                    prof_cmds=('list:List profiles' 'create:Create a profile' 'show:Show profile details' 'delete:Delete a profile' 'use:Set default profile')
                    _describe 'subcommand' prof_cmds
                    ;;
                enforce)
                    local -a enforce_cmds
                    enforce_cmds=('status:Engine status' 'policies:List policies' 'history:Action history' 'block:Block an address or an IPv4 range' 'undo:Remove the block of an address' 'enable:Enable module' 'disable:Disable module' 'dry-run:Toggle dry-run' 'test:Simulate alert' 'preset:Preview or generate a new dry-run draft' 'webhooks:Webhook dispatcher' 'approvals:Approval gates' 'batching:Alert batcher' 'escalations:Escalation timers' 'chains:Action chains')
                    _describe 'subcommand' enforce_cmds
                    ;;
                completions)
                    _values 'shell' bash zsh fish powershell
                    ;;
                help)
                    _describe 'command' commands
                    ;;
            esac
            ;;
    esac
}

if (( $+compstate )); then
    _1sec "$@"
else
    compdef _1sec 1sec
fi
`)
}

func fishCompletions() string {
	return withSecondCommands("fish", `# 1sec fish completions
# Add: 1sec completions fish | source

complete -c 1sec -f

# Main commands
complete -c 1sec -n '__fish_use_subcommand' -a up -d 'Start the 1SEC engine'
complete -c 1sec -n '__fish_use_subcommand' -a stop -d 'Stop a running instance'
complete -c 1sec -n '__fish_use_subcommand' -a status -d 'Show instance status'
complete -c 1sec -n '__fish_use_subcommand' -a alerts -d 'Manage alerts'
complete -c 1sec -n '__fish_use_subcommand' -a scan -d 'Scan a payload'
complete -c 1sec -n '__fish_use_subcommand' -a modules -d 'Manage modules'
complete -c 1sec -n '__fish_use_subcommand' -a config -d 'Manage configuration'
complete -c 1sec -n '__fish_use_subcommand' -a check -d 'Pre-flight diagnostics'
complete -c 1sec -n '__fish_use_subcommand' -a rules -d 'Check your own detection rules'
complete -c 1sec -n '__fish_use_subcommand' -a service -d 'Let the system start 1-SEC and keep it running'
complete -c 1sec -n '__fish_use_subcommand' -a api -d 'Routes of your application'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) api' -a 'list exceptions check test'
complete -c 1sec -n '__fish_use_subcommand' -a compliance -d 'Supporting evidence for a framework'
complete -c 1sec -n '__fish_use_subcommand' -a incidents -d 'See attack chains with all that belongs to them'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -a 'show explain close reopen assign'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l show-prompt
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l state -x -a 'open closed'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l format -x -a 'table json markdown html'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l output -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l note -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l to -x
complete -c 1sec -n '__fish_use_subcommand' -a mcp -d 'Let an AI assistant read alerts'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp' -l events -d 'Also search the stored events'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) mcp' -l tls
complete -c 1sec -n '__fish_use_subcommand' -a ask -d 'Search alerts and events with a question in your own words'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ask' -l show-prompt
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ask' -l limit -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ask' -l json
complete -c 1sec -n '__fish_use_subcommand' -a restore -d 'Get files back from copies'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore; and test (count (commandline -opc)) -eq 2' -xa 'list preview copy'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l copy -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l before -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l alert -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l to -xa '(__fish_complete_directories)'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l with -xa 'restic borg'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) restore' -l repo -x
complete -c 1sec -n '__fish_use_subcommand' -a ai -d 'Connect an AI model for a second opinion on chat messages'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -xa 'connect disconnect ollama openrouter'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l endpoint -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l key-file -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l provider -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l key-limit -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) ai' -l yes
complete -c 1sec -n '__fish_use_subcommand' -a usb -d 'Block new USB storage on Linux'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) usb' -xa 'status block allow'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) usb' -l yes
complete -c 1sec -n '__fish_use_subcommand' -a isolate -d 'Cut this computer off the network'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -xa 'status end'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l for -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l at-machine
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l from -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) isolate' -l yes
complete -c 1sec -n '__fish_use_subcommand' -a devices -d 'See the devices on your network'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) devices' -xa 'list show accept forget export'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) devices' -l json
complete -c 1sec -n '__fish_use_subcommand' -a agents -d 'See and pause AI agents'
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
complete -c 1sec -n 'contains -- (__fish_nth_token 1) compliance' -l framework -xa 'pci hipaa soc2 nist iso27001'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) compliance' -l days -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) compliance' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l host -d 'Check the settings of this computer'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l accounts -d 'List the accounts to review'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l staff -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l passwords -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l files -r -F -d 'Check deployment files'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l github -x -d 'Check a GitHub repository'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l github-api -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l cluster -d 'Check a running Kubernetes cluster'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l kubeconfig -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l context -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l new-only -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l fail-on -x -a 'high medium low'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l strict
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l output -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l aws -d 'Show the last AWS result of the engine'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l ai-tools -d 'List AI assistants and MCP servers'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l project -d 'Also read a project folder' -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l all-users -d 'Also read other users'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l updates
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a 'tls ssh crypto'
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
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a mail -d 'Look for fraud in mail files'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a media -d 'Show what a file says about its origin'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a domain -d 'Say who can write mail in your name'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l server -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l selector -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l no-look-alikes
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l age
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l list-names
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l certificates
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l remember -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l report -r
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l dns-server -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a directory -d 'Check the settings of an Active Directory'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l user -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l ldif -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l base -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l ordinary
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -a services -d 'Check the settings of database and web servers'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l root -r
complete -c 1sec -n '__fish_use_subcommand' -a update -d 'See if a newer release is available'
complete -c 1sec -n '__fish_use_subcommand' -a logs -d 'Fetch logs'
complete -c 1sec -n '__fish_use_subcommand' -a events -d 'Submit events'
complete -c 1sec -n '__fish_use_subcommand' -a export -d 'Export alerts/events'
complete -c 1sec -n '__fish_use_subcommand' -a profile -d 'Manage profiles'
complete -c 1sec -n '__fish_use_subcommand' -a agent -d 'Guide for an AI assistant'
complete -c 1sec -n '__fish_use_subcommand' -a protect -d 'Plan local collection and gateway protection'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l config -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l host -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l port -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l api-key -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l format -xa 'table json csv html'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l output -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l timeout -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l profile -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l inputs
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l inputs-stdin
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l by-module
complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l expect-input -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l expect-input -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l views
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l view -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l exposure
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l action -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l api-key -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l once
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l full
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l web
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l refresh -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l plain
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l config -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l profile -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l host -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l port -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l filter -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l raw
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l notify
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l target -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l revision -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l value -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l reason -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l days -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l confirm
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l asset -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l status -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l query -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l sort -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l limit -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l offset -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) uninstall' -l apply
complete -c 1sec -n 'contains -- (__fish_nth_token 1) uninstall' -l confirm
complete -c 1sec -n 'contains -- (__fish_nth_token 1) uninstall' -l binary-only
complete -c 1sec -n 'contains -- (__fish_nth_token 1) uninstall' -l keep-data
complete -c 1sec -n 'contains -- (__fish_nth_token 1) uninstall' -l archive-dir -x -a '(__fish_complete_directories)'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l view -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l asset -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l status -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l offset -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l limit -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l config -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l profile -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l api-key -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l host -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l port -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l explain -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l revision -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l allow-public-facts
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l provider -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) exposure' -l model -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) update' -l remind -x -a 'on off' -n 'not __fish_seen_argument -l json -l format'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) update' -l json -n 'not __fish_seen_argument -l remind'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) update' -l format -x -a json -n 'not __fish_seen_argument -l remind'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l profile
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l preset
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l auth-log
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l web-log
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l quarantine
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l config
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l operator
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l source
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l target
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l action
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l expires
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l per-minute
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l hold-name
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l hold-seconds
complete -c 1sec -n 'contains -- (__fish_nth_token 1) protect' -l rate-denials
complete -c 1sec -n '__fish_use_subcommand' -a uninstall -d 'Preview removal and keep user data'
complete -c 1sec -n '__fish_use_subcommand' -a dashboard -d 'Live TUI dashboard'
complete -c 1sec -n '__fish_use_subcommand' -a console -d 'Offline command browser'
complete -c 1sec -n '__fish_use_subcommand' -a init -d 'Generate config file'
complete -c 1sec -n '__fish_use_subcommand' -a setup -d 'Configure 1SEC'
complete -c 1sec -n '__fish_use_subcommand' -a doctor -d 'Check a local setup'
complete -c 1sec -n '__fish_use_subcommand' -a docker -d 'Docker deployment'
complete -c 1sec -n '__fish_use_subcommand' -a correlator -d 'Inspect threat correlator'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) correlator; and test (count (commandline -opc)) -eq 2' -a 'history timeline'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) correlator; and contains -- (__fish_nth_token 2) timeline' -l format -xa 'table json html'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) correlator; and contains -- (__fish_nth_token 2) timeline' -l json
complete -c 1sec -n 'contains -- (__fish_nth_token 1) correlator; and contains -- (__fish_nth_token 2) timeline' -l output -r -F
complete -c 1sec -n '__fish_use_subcommand' -a threats -d 'Query IP threat scoring'
complete -c 1sec -n '__fish_use_subcommand' -a rust -d 'Rust sidecar status'
complete -c 1sec -n '__fish_use_subcommand' -a exposure -d 'Read reported inventory and advisory coverage'
complete -c 1sec -n '__fish_use_subcommand' -a enforce -d 'Manage automated threat response'
complete -c 1sec -n '__fish_use_subcommand' -a collect -d 'Start reference log collectors'
complete -c 1sec -n '__fish_use_subcommand' -a archive -d 'Manage the cold archive'
complete -c 1sec -n '__fish_use_subcommand' -a audit-collector -d 'Run a dedicated HTTPS audit receiver'
complete -c 1sec -n '__fish_use_subcommand' -a self-test -d 'Check module startup offline'
complete -c 1sec -n '__fish_use_subcommand' -a completions -d 'Shell completions'
complete -c 1sec -n '__fish_use_subcommand' -a version -d 'Print version'
complete -c 1sec -n '__fish_use_subcommand' -a help -d 'Show help'

# alerts subcommands
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a ack -d 'Acknowledge alert'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a resolve -d 'Resolve alert'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a false-positive -d 'Mark false positive'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a ignore -d 'Keep alerts like one quiet for a time'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a exceptions -d 'List or remove exceptions'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a get -d 'Get alert by ID'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a explain -d 'Ask the connected AI model about an alert'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -l show-prompt -d 'With explain: print the request and send nothing'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a delete -d 'Delete alert by ID'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a clear -d 'Clear all alerts'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) events' -a search -d 'Look through stored events'

# modules subcommands
complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a info -d 'Module details'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a evidence -d 'Read saved module evidence offline'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a techniques -d 'Attack techniques that alerts can name'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a enable -d 'Enable module'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a disable -d 'Disable module'

# scan subcommands and options
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan; and test (count (commandline -opc)) -eq 2' -a model -d 'Check model files before you open them'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan; and test (count (commandline -opc)) -eq 2' -a dataset -d 'List rows of a dataset to look at'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan; and test (count (commandline -opc)) -eq 2' -a wheelhouse -d 'Check Python packages against a list'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l input -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l write-list -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l list -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l signature -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l key -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l against -r -F
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l odd-labels
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l module -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l type -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l severity -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l wait-timeout -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l format -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l profile -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l formats -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l text -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l label -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l limit -x
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l wait
complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan' -l json

# docker subcommands
complete -c 1sec -n 'contains -- (__fish_nth_token 1) docker' -a 'up down logs status build pull'

# export subcommands
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export' -l type -d 'Export type' -ra 'alerts events'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) export' -l format -d 'Output format' -ra 'json csv sarif'

# profile subcommands
complete -c 1sec -n 'contains -- (__fish_nth_token 1) profile' -a 'list create show delete use'

# completions subcommands
complete -c 1sec -n 'contains -- (__fish_nth_token 1) completions' -a 'bash zsh fish powershell'

# enforce subcommands
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a status -d 'Engine status'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a policies -d 'List policies'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a history -d 'Action history'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a enable -d 'Enable module'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a disable -d 'Disable module'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a 'dry-run' -d 'Toggle dry-run'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a test -d 'Simulate alert'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a preset -d 'Preview or generate a new dry-run draft'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a webhooks -d 'Webhook dispatcher'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a approvals -d 'Approval gates'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a batching -d 'Alert batcher'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a escalations -d 'Escalation timers'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a block -d 'Block an address or an IPv4 range'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a undo -d 'Remove the block of an address'
complete -c 1sec -n 'contains -- (__fish_nth_token 1) enforce' -a chains -d 'Action chains'

# Global flags
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l config -d 'Config file path' -r -F
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l api-key -d 'API key' -r
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l format -d 'Output format' -ra 'table json csv sarif'
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l profile -d 'Named profile' -r
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l output -d 'Output file' -r -F
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l host -d 'API host' -r
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l port -d 'API port' -r
complete -c 1sec -n 'not contains -- (__fish_nth_token 1) dashboard exposure uninstall update status; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline' -l timeout -d 'Request timeout' -r
complete -c 1sec -l help -d 'Show help'
`)
}

func powershellCompletions() string {
	return withSecondCommands("powershell", `# 1sec PowerShell completions
# Add: 1sec completions powershell | Out-String | Invoke-Expression

Register-ArgumentCompleter -Native -CommandName 1sec -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commands = @{
        'up' = 'Start the 1SEC engine'
        'stop' = 'Stop a running instance'
        'status' = 'Show instance status'
        'alerts' = 'Manage alerts'
        'scan' = 'Scan a payload'
        'modules' = 'Manage modules'
        'config' = 'Manage configuration'
        'check' = 'Pre-flight diagnostics'
        'rules' = 'Check your own detection rules'
        'service' = 'Let the system start 1-SEC and keep it running'
        'api' = 'Routes of your application and its OpenAPI file'
        'compliance' = 'Supporting evidence for a framework'
        'incidents' = 'See attack chains with all that belongs to them'
        'mcp' = 'Let an AI assistant read alerts'
        'ask' = 'Search alerts and events with a question in your own words'
        'restore' = 'Get files back from copies'
        'ai' = 'Connect an AI model for a second opinion on chat messages'
        'usb' = 'Block new USB storage on Linux'
        'isolate' = 'Cut this computer off the network'
        'devices' = 'See the devices on your network'
        'agents' = 'See and pause AI agents'
        'agent-hook' = 'Hook for Claude Code, Codex and Cursor'
        'mcp-gateway' = 'Start a local MCP server behind a gateway'
        'update' = 'See if a newer release is available'
        'logs' = 'Fetch logs'
        'events' = 'Submit events'
        'export' = 'Export alerts/events'
        'profile' = 'Manage profiles'
        'protect' = 'Plan local collection and gateway protection'
        'uninstall' = 'Preview removal and keep user data'
        'dashboard' = 'Live TUI dashboard'
        'console' = 'Offline command browser'
        'init' = 'Generate config file'
        'setup' = 'Configure 1SEC'
        'doctor' = 'Check a local setup'
        'docker' = 'Docker deployment'
        'correlator' = 'Inspect threat correlator'
        'threats' = 'Query IP threat scoring'
        'rust' = 'Rust sidecar status'
        'exposure' = 'Read reported inventory and advisory coverage'
        'enforce' = 'Manage automated threat response'
        'collect' = 'Start reference log collectors'
        'archive' = 'Manage the cold archive'
        'audit-collector' = 'Run a dedicated HTTPS audit receiver'
        'agent' = 'Guide for an AI assistant'
        'self-test' = 'Check module startup offline'
        'completions' = 'Shell completions'
        'version' = 'Print version'
        'help' = 'Show help'
    }

    $elements = $commandAst.CommandElements
    $command = if ($elements.Count -gt 1) { $elements[1].Value } else { '' }

    if ($elements.Count -lt 2 -or ($elements.Count -eq 2 -and $wordToComplete)) {
        $commands.GetEnumerator() | Where-Object { $_.Key -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_.Key, $_.Key, 'ParameterValue', $_.Value)
        }
    } else {
        switch ($command) {
            'alerts' {
                @('ack', 'resolve', 'false-positive', 'ignore', 'exceptions', 'get', 'explain', 'delete', 'clear', '--show-prompt') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'events' {
                @('search') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'modules' {
                @('info', 'evidence', 'techniques', 'enable', 'disable') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'docker' {
                @('up', 'down', 'logs', 'status', 'build', 'pull') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'status' {
                $options = @('--config', '--host', '--port', '--api-key', '--format', '--json', '--output', '--timeout', '--profile', '--inputs', '--inputs-stdin', '--by-module', '--expect-input')
                $prev = if ($wordToComplete) { $elements[-2].Value } else { $elements[-1].Value }
                if ($prev -eq '--format') { $options = @('table', 'json', 'csv', 'html') }
                $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'dashboard' {
                @('--expect-input', '--views', '--view', '--exposure', '--action', '--api-key', '--once', '--full', '--web', '--refresh', '--plain', '--config', '--profile', '--host', '--port', '--filter', '--raw', '--notify', '--target', '--revision', '--value', '--reason', '--days', '--confirm', '--asset', '--status', '--query', '--sort', '--limit', '--offset') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'api' {
                @('list', 'exceptions', 'check', 'test', '--undeclared', '--open', '--strict', '--json', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            { $_ -in 'check', 'export' } {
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
            'incidents' {
                @('show', 'explain', 'close', 'reopen', 'assign', '--show-prompt', '--state', '--limit', '--json', '--format', '--output', '--note', '--to', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'mcp' {
                @('--events', '--host', '--port', '--tls', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'ask' {
                @('--show-prompt', '--limit', '--json', '--format', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'restore' {
                @('list', 'preview', 'copy', '--copy', '--before', '--alert', '--to', '--with', '--repo', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'ai' {
                @('connect', 'disconnect', 'ollama', 'openrouter', '--endpoint', '--key-file', '--provider', '--key-limit', '--yes', '--config', '--profile') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'usb' {
                @('status', 'block', 'allow', '--yes', '--config') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'isolate' {
                @('status', 'end', '--for', '--at-machine', '--from', '--yes', '--config') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'devices' {
                @('list', 'show', 'accept', 'forget', 'export', '--json', '--format', '--config', '--profile', '--host', '--port', '--api-key', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'agents' {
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
            'compliance' {
                $options = @('--framework', '--days', '--json', '--format', '--config', '--profile', '--host', '--port', '--api-key', '--timeout')
                $prev = if ($wordToComplete) { $elements[-2].Value } else { $elements[-1].Value }
                if ($prev -eq '--framework') { $options = @('pci', 'hipaa', 'soc2', 'nist', 'iso27001') }
                $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'scan' {
                @('wheelhouse', 'model', 'dataset', '--module', '--type', '--severity', '--input', '--wait', '--wait-timeout', '--format', '--profile', '--json', '--write-list', '--list', '--signature', '--key', '--formats', '--text', '--label', '--against', '--odd-labels', '--limit') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'check' {
                @('mail', 'media', 'domain', 'directory', 'services', '--server', '--selector', '--no-look-alikes', '--age', '--list-names', '--report', '--certificates', '--remember', '--dns-server', '--user', '--ldif', '--starttls', '--ca-file', '--base', '--ordinary', '--root') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
                @('--host', '--accounts', '--staff', '--passwords', '--files', '--github', '--github-api', '--cluster', '--aws', '--ai-tools', '--project', '--all-users', '--kubeconfig', '--context', '--new-only', '--fail-on', '--strict', '--output', '--json', '--format', '--config', '--profile', '--updates') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'uninstall' {
                @('--apply', '--confirm', '--binary-only', '--keep-data', '--archive-dir') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'exposure' {
                @('--view', '--asset', '--status', '--offset', '--limit', '--config', '--profile', '--api-key', '--host', '--port', '--explain', '--revision', '--allow-public-facts', '--provider', '--model') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'update' {
                $options = @('--remind', '--json', '--format')
                $prev = if ($wordToComplete) { $elements[-2].Value } else { $elements[-1].Value }
                if ($prev -eq '--remind') { $options = @('on', 'off') }
                if ($prev -eq '--format') { $options = @('json') }
                $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'protect' {
                @('--profile', '--preset', '--auth-log', '--web-log', '--quarantine', '--json', '--config', '--operator', '--source', '--target', '--action', '--expires', '--per-minute', '--hold-name', '--hold-seconds', '--rate-denials') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'correlator' {
                if ($elements.Count -gt 2 -and $elements[2].Value -eq 'timeline') {
                    $prev = if ($wordToComplete) { $elements[-2].Value } else { $elements[-1].Value }
                    $options = if ($prev -eq '--format') { 'table', 'json', 'html' } else { '--format', '--json', '--output' }
                    $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                    }
                    return
                }
                @('history', 'timeline', '--format', '--json', '--profile', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'threats' {
                @('--format', '--json', '--blocked', '--profile', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'rust' {
                @('--format', '--json', '--profile', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'export' {
                @('--type', '--format', '--output', '--severity', '--module') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'profile' {
                @('list', 'create', 'show', 'delete', 'use') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'enforce' {
                @('status', 'policies', 'history', 'block', 'undo', 'enable', 'disable', 'dry-run', 'test', 'preset', 'webhooks', 'approvals', 'batching', 'escalations', 'chains') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'completions' {
                @('bash', 'zsh', 'fish', 'powershell') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
        }
    }
}
`)
}
