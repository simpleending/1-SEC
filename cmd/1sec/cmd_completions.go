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
	return `# 1sec bash completions
# Add to ~/.bashrc: source <(1sec completions bash)

_1sec_completions() {
    local cur prev commands
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    commands="up stop status alerts scan modules config check update uninstall logs events export profile dashboard agent protect console init docker correlator threats rust exposure enforce collect archive audit-collector self-test completions version setup doctor help"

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
            COMPREPLY=( $(compgen -W "ack resolve false-positive reviews get delete clear --note --severity --module --status --limit --format --output" -- "${cur}") )
            return 0
            ;;
        modules)
            COMPREPLY=( $(compgen -W "info enable disable --format --tier" -- "${cur}") )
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
            COMPREPLY=( $(compgen -W "--views --view --exposure --action --api-key --once --full --web --refresh --plain --config --profile --host --port --filter --raw --notify --target --revision --value --reason --days --confirm --asset --status --query --sort --limit --offset" -- "${cur}") )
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
            COMPREPLY=( $(compgen -W "--format --json --profile --timeout" -- "${cur}") )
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
            COMPREPLY=( $(compgen -W "status policies history undo enable disable dry-run test preset webhooks approvals batching escalations chains --format" -- "${cur}") )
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
`
}

func zshCompletions() string {
	return `#compdef 1sec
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
                    alert_cmds=('ack:Acknowledge an alert' 'resolve:Resolve an alert' 'false-positive:Mark as false positive' 'get:Get alert by ID' 'delete:Delete an alert' 'clear:Clear all alerts')
                    _describe 'subcommand' alert_cmds
                    ;;
                modules)
                    local -a mod_cmds
                    mod_cmds=('info:Show module details' 'enable:Enable a module' 'disable:Disable a module')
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
                dashboard)
                    _arguments '--views' '--view:value:' '--exposure' '--action:value:' '--api-key:value:' '--once' '--full' '--web' '--refresh:value:' '--plain' '--config:file:_files' '--profile:value:' '--host:value:' '--port:value:' '--filter:value:' '--raw' '--notify' '--target:value:' '--revision:value:' '--value:value:' '--reason:value:' '--days:value:' '--confirm' '--asset:value:' '--status:value:' '--query:value:' '--sort:value:' '--limit:value:' '--offset:value:'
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
                    _arguments '--format[Output format]:format:(table json)' '--json[JSON output]' '--profile[Named profile]:profile:' '--timeout[Request timeout]:timeout:'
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
                    enforce_cmds=('status:Engine status' 'policies:List policies' 'history:Action history' 'undo:Remove the block of an address' 'enable:Enable module' 'disable:Disable module' 'dry-run:Toggle dry-run' 'test:Simulate alert' 'preset:Preview or generate a new dry-run draft' 'webhooks:Webhook dispatcher' 'approvals:Approval gates' 'batching:Alert batcher' 'escalations:Escalation timers' 'chains:Action chains')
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
`
}

func fishCompletions() string {
	return `# 1sec fish completions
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
complete -c 1sec -n '__fish_use_subcommand' -a update -d 'See if a newer release is available'
complete -c 1sec -n '__fish_use_subcommand' -a logs -d 'Fetch logs'
complete -c 1sec -n '__fish_use_subcommand' -a events -d 'Submit events'
complete -c 1sec -n '__fish_use_subcommand' -a export -d 'Export alerts/events'
complete -c 1sec -n '__fish_use_subcommand' -a profile -d 'Manage profiles'
complete -c 1sec -n '__fish_use_subcommand' -a agent -d 'Guide for an AI assistant'
complete -c 1sec -n '__fish_use_subcommand' -a protect -d 'Plan local collection and gateway protection'
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l views
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l view -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l exposure
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l action -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l api-key -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l once
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l full
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l web
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l refresh -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l plain
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l config -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l profile -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l host -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l port -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l filter -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l raw
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l notify
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l target -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l revision -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l value -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l reason -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l days -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l confirm
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l asset -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l status -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l query -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l sort -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l limit -r
complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l offset -r
complete -c 1sec -n '__fish_seen_subcommand_from uninstall' -l apply
complete -c 1sec -n '__fish_seen_subcommand_from uninstall' -l confirm
complete -c 1sec -n '__fish_seen_subcommand_from uninstall' -l binary-only
complete -c 1sec -n '__fish_seen_subcommand_from uninstall' -l keep-data
complete -c 1sec -n '__fish_seen_subcommand_from uninstall' -l archive-dir -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l view -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l asset -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l status -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l offset -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l limit -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l config -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l profile -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l api-key -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l host -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l port -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l explain -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l revision -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l allow-public-facts
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l provider -r
complete -c 1sec -n '__fish_seen_subcommand_from exposure' -l model -r
complete -c 1sec -n '__fish_seen_subcommand_from update' -l remind -r -a 'on off'
complete -c 1sec -n '__fish_seen_subcommand_from update' -l json
complete -c 1sec -n '__fish_seen_subcommand_from update' -l format -r -a json
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l profile
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l preset
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l auth-log
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l web-log
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l quarantine
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l json
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l config
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l operator
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l source
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l target
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l action
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l expires
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l per-minute
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l hold-name
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l hold-seconds
complete -c 1sec -n '__fish_seen_subcommand_from protect' -l rate-denials
complete -c 1sec -n '__fish_use_subcommand' -a uninstall -d 'Preview removal and keep user data'
complete -c 1sec -n '__fish_use_subcommand' -a dashboard -d 'Live TUI dashboard'
complete -c 1sec -n '__fish_use_subcommand' -a console -d 'Offline command browser'
complete -c 1sec -n '__fish_use_subcommand' -a init -d 'Generate config file'
complete -c 1sec -n '__fish_use_subcommand' -a setup -d 'Configure 1SEC'
complete -c 1sec -n '__fish_use_subcommand' -a doctor -d 'Check a local setup'
complete -c 1sec -n '__fish_use_subcommand' -a docker -d 'Docker deployment'
complete -c 1sec -n '__fish_use_subcommand' -a correlator -d 'Inspect threat correlator'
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
complete -c 1sec -n '__fish_seen_subcommand_from alerts' -a ack -d 'Acknowledge alert'
complete -c 1sec -n '__fish_seen_subcommand_from alerts' -a resolve -d 'Resolve alert'
complete -c 1sec -n '__fish_seen_subcommand_from alerts' -a false-positive -d 'Mark false positive'
complete -c 1sec -n '__fish_seen_subcommand_from alerts' -a get -d 'Get alert by ID'
complete -c 1sec -n '__fish_seen_subcommand_from alerts' -a delete -d 'Delete alert by ID'
complete -c 1sec -n '__fish_seen_subcommand_from alerts' -a clear -d 'Clear all alerts'

# modules subcommands
complete -c 1sec -n '__fish_seen_subcommand_from modules' -a info -d 'Module details'
complete -c 1sec -n '__fish_seen_subcommand_from modules' -a enable -d 'Enable module'
complete -c 1sec -n '__fish_seen_subcommand_from modules' -a disable -d 'Disable module'

# docker subcommands
complete -c 1sec -n '__fish_seen_subcommand_from docker' -a 'up down logs status build pull'

# export subcommands
complete -c 1sec -n '__fish_seen_subcommand_from export' -l type -d 'Export type' -ra 'alerts events'
complete -c 1sec -n '__fish_seen_subcommand_from export' -l format -d 'Output format' -ra 'json csv sarif'

# profile subcommands
complete -c 1sec -n '__fish_seen_subcommand_from profile' -a 'list create show delete use'

# completions subcommands
complete -c 1sec -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish powershell'

# enforce subcommands
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a status -d 'Engine status'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a policies -d 'List policies'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a history -d 'Action history'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a enable -d 'Enable module'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a disable -d 'Disable module'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a 'dry-run' -d 'Toggle dry-run'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a test -d 'Simulate alert'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a preset -d 'Preview or generate a new dry-run draft'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a webhooks -d 'Webhook dispatcher'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a approvals -d 'Approval gates'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a batching -d 'Alert batcher'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a escalations -d 'Escalation timers'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a undo -d 'Remove the block of an address'
complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a chains -d 'Action chains'

# Global flags
complete -c 1sec -l config -d 'Config file path' -r -F
complete -c 1sec -l api-key -d 'API key' -r
complete -c 1sec -l format -d 'Output format' -ra 'table json csv sarif'
complete -c 1sec -l profile -d 'Named profile' -r
complete -c 1sec -l output -d 'Output file' -r -F
complete -c 1sec -l host -d 'API host' -r
complete -c 1sec -l port -d 'API port' -r
complete -c 1sec -l timeout -d 'Request timeout' -r
complete -c 1sec -l help -d 'Show help'
`
}

func powershellCompletions() string {
	return `# 1sec PowerShell completions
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
                @('ack', 'resolve', 'false-positive', 'get', 'delete', 'clear') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'modules' {
                @('info', 'enable', 'disable') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'docker' {
                @('up', 'down', 'logs', 'status', 'build', 'pull') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
                }
            }
            'dashboard' {
                @('--views', '--view', '--exposure', '--action', '--api-key', '--once', '--full', '--web', '--refresh', '--plain', '--config', '--profile', '--host', '--port', '--filter', '--raw', '--notify', '--target', '--revision', '--value', '--reason', '--days', '--confirm', '--asset', '--status', '--query', '--sort', '--limit', '--offset') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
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
                @('--format', '--json', '--profile', '--timeout') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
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
                @('status', 'policies', 'history', 'undo', 'enable', 'disable', 'dry-run', 'test', 'preset', 'webhooks', 'approvals', 'batching', 'escalations', 'chains') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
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
`
}
