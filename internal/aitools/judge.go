package aitools

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/1sec-project/1sec/internal/redact"
)

func (r *Report) judge(s source, settings map[string]any, env Env) {
	for _, key := range []string{"mcpServers", "servers", "mcp_servers"} {
		r.servers(s, table(settings[key]), "", env)
	}
	r.servers(s, table(table(settings["mcp"])["servers"]), "", env)
	if s.assistant == claudeCode {
		projects := table(settings["projects"])
		for _, folder := range slices.Sorted(maps.Keys(projects)) {
			r.servers(s, table(table(projects[folder])["mcpServers"]), folder, env)
		}
	}

	commands := hookCommands(settings["hooks"], 0)
	a := r.assistant(s.assistant)
	a.Hooks += len(commands)
	r.addHooks(s, commands)
	own := slices.ContainsFunc(commands, func(c string) bool { return strings.Contains(c, "agent-hook") && strings.Contains(c, "1sec") })
	a.Watched = a.Watched || own
	if s.scope == "project" && len(commands) > 0 && !own {
		r.find(s, Medium, "project_hooks", "hooks", fmt.Sprintf("this folder brings %d hook commands that run by themselves when the assistant works here", len(commands)),
			"read the commands before you trust this folder")
	}

	r.permissions(s, settings)
	if s.assistant == claudeCode {
		r.plugins(s, settings)
	}
}

// servers lists one group of MCP servers.
func (r *Report) servers(s source, all map[string]any, folder string, env Env) {
	for _, name := range slices.Sorted(maps.Keys(all)) {
		set, ok := all[name].(map[string]any)
		if !ok {
			continue
		}
		if len(r.Servers) >= maxServers {
			r.LeftOut++
			continue
		}
		out := Server{Assistant: s.assistant, Name: show(name), Scope: s.scope, File: show(s.path), Folder: show(folder), Transport: "unknown"}
		args := texts(set["args"])
		program := text(set["command"])
		if list := texts(set["command"]); len(list) > 0 {
			program, args = list[0], append(list[1:], args...)
		}
		address := first(text(set["url"]), text(set["httpUrl"]), text(set["serverUrl"]))
		switch {
		case program != "":
			out.Transport = "local"
			program, args = unwrap(program, args)
			out.Program, out.Arguments = show(base(program)), len(args)
			var exact bool
			out.Package, exact = started(base(program), args)
			if out.Package != "" && !exact {
				r.find(s, Low, "package_without_version", name, "the package "+out.Package+" is fetched without an exact version, so a new release runs at the next start",
					"write the exact version, for example name@1.2.3")
			}
			r.command(s, name, program, args, env)
		case address != "":
			out.Transport, out.Address = "remote", safeAddress(address)
			if u, err := url.Parse(address); err == nil && strings.EqualFold(u.Scheme, "http") && !loopback(u.Hostname()) {
				r.find(s, Medium, "server_without_tls", name, "calls and answers travel without encryption to "+u.Hostname(), "use an https address")
			}
		}
		var literal []string
		for _, group := range []string{"env", "headers", "http_headers"} {
			values := table(set[group])
			for _, key := range slices.Sorted(maps.Keys(values)) {
				if group == "env" {
					out.Environment = append(out.Environment, show(key))
				} else {
					out.Headers = append(out.Headers, show(key))
				}
				if value := text(values[key]); !pointsElsewhere(key, value) && (redact.Name(key) || redact.Secret(value)) {
					literal = append(literal, show(key))
				}
			}
		}
		if slices.ContainsFunc(args, holdsKey) || redact.Secret(strings.Join(args, " ")) {
			literal = append(literal, "an argument")
		}
		if address != "" && addressHoldsKey(address) {
			literal = append(literal, "the address")
		}
		if len(literal) > 0 {
			r.find(s, Medium, "key_in_settings", name, "a key stands in plain text in "+strings.Join(literal[:min(len(literal), 10)], ", "),
				"keep the key in an environment variable or a password store, and replace this key")
		}
		enabled, set1 := set["enabled"].(bool)
		out.Disabled = truth(set["disabled"]) || set1 && !enabled
		if truth(set["trust"]) && s.assistant == gemini {
			r.find(s, Medium, "approval_off", name, "trust is on, so its tools run without a question", "remove trust")
		}
		r.Servers = append(r.Servers, out)
		r.addServer(s, out, program, args, address, set)
		r.assistant(s.assistant).Servers++
	}
}

var (
	fetchesAndRuns = regexp.MustCompile(`(?i)(curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)\b.{1,500}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b.{1,500}\|\s*(iex|invoke-expression|python3?|node|perl)\b|/dev/(tcp|udp)/|\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}`)
	shells         = []string{"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"}
	// Programs that run whatever text they are given.
	interpreters = append([]string{"python", "python3", "node", "perl", "ruby", "php", "sudo", "ssh", "eval", "env", "xargs"}, shells...)
	exactVersion = regexp.MustCompile(`(@|==)v?\d+\.\d+[\w.+-]*$|@[0-9a-f]{40}$|@sha256:[0-9a-f]{64}$`)
)

func (r *Report) command(s source, name, program string, args []string, env Env) {
	line := program + " " + strings.Join(args, " ")
	shell := slices.Contains(shells, base(program)) && slices.ContainsFunc(args, func(a string) bool {
		a = strings.ToLower(a)
		return a == "-c" || a == "/c" || a == "-lc" || a == "-command" || strings.HasPrefix(a, "-e")
	})
	switch {
	case shell && fetchesAndRuns.MatchString(line):
		r.find(s, High, "server_runs_download", name, "its start command fetches a program and runs it, or hides what it runs", "do not start it; find out who added it")
	case shell:
		r.find(s, Low, "server_through_shell", name, "it starts through a shell command, so the real program is not listed here", "read the command in the file")
	}
	for _, path := range append([]string{program}, args...) {
		if temporary(path, env) && (path == program || scriptName.MatchString(path)) {
			r.find(s, Medium, "program_in_open_folder", name, "its program lies in a folder for temporary or downloaded files", "install it in a fixed folder that only you can change")
			return
		}
	}
}

var (
	scriptName = regexp.MustCompile(`(?i)\.(js|mjs|cjs|ts|py|sh|ps1|bat|cmd|exe|jar|rb|pl|php|app)$`)
	tempFolder = regexp.MustCompile(`(?i)^(/private)?/(var/)?tmp/|^/dev/shm/|^/var/folders/|[/\\]appdata[/\\]local[/\\]temp[/\\]|^[a-z]:[/\\](windows[/\\])?temp[/\\]|^%te?mp%[/\\]|^\$\{?(env:)?te?mp(dir)?\}?[/\\]`)
)

func temporary(path string, env Env) bool {
	if tempFolder.MatchString(path) {
		return true
	}
	low := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	for _, home := range append([]string{env.Home, "~", "$HOME", "${HOME}", "%USERPROFILE%"}, env.Homes...) {
		if home != "" && strings.HasPrefix(low, strings.ToLower(strings.ReplaceAll(home, `\`, "/"))+"/downloads/") {
			return true
		}
	}
	return false
}

// unwrap looks through "cmd /c npx ...", the usual form on Windows, and env.
func unwrap(program string, args []string) (string, []string) {
	for range 3 {
		switch {
		case base(program) == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c") && !strings.ContainsAny(args[1], " &|"):
			program, args = args[1], args[2:]
		case base(program) == "env" && len(args) > 0:
			i := 0
			for i < len(args) && strings.Contains(args[i], "=") {
				i++
			}
			if i == len(args) || strings.HasPrefix(args[i], "-") {
				return program, args
			}
			program, args = args[i], args[i+1:]
		default:
			return program, args
		}
	}
	return program, args
}

// started names the package, image or script that a program starts, and says
// if the version is exact. A script of its own has no version to fix.
func started(program string, args []string) (string, bool) {
	var withValue, named []string
	switch {
	case program == "npx" || program == "bunx":
		withValue, named = []string{"-c", "--call", "--registry"}, []string{"-p", "--package"}
	case program == "uvx":
		withValue, named = []string{"--python", "-p", "--with", "--index-url", "--with-requirements", "--index"}, []string{"--from"}
	case len(args) > 1 && (program == "pnpm" || program == "yarn") && args[0] == "dlx", len(args) > 1 && program == "bun" && args[0] == "x",
		len(args) > 1 && program == "pipx" && args[0] == "run", len(args) > 1 && program == "npm" && (args[0] == "exec" || args[0] == "x"):
		args, named = args[1:], []string{"--package", "--spec"}
	case program == "uv" && len(args) > 2 && args[0] == "tool" && args[1] == "run":
		args, withValue, named = args[2:], []string{"--python", "-p", "--with", "--index-url"}, []string{"--from"}
	case (program == "docker" || program == "podman") && len(args) > 1 && args[0] == "run":
		withValue = []string{"-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "-p", "--publish", "--network", "--net", "-w", "--workdir",
			"-u", "--user", "--entrypoint", "--add-host", "-l", "--label", "--platform", "--pull", "-m", "--memory", "--cpus"}
		image := firstWord(args[1:], withValue)
		return show(image), true // an image tag is a name, and its rules differ
	case slices.Contains([]string{"node", "python", "python3", "deno", "bun", "ruby", "java", "tsx", "ts-node"}, program):
		for _, a := range args {
			if scriptName.MatchString(a) {
				return show(a), true
			}
		}
		return "", true
	default:
		return "", true
	}
	name := ""
	for i, a := range args {
		key, value, inline := strings.Cut(a, "=")
		if slices.Contains(named, key) {
			if inline {
				name = value
			} else if i+1 < len(args) {
				name = args[i+1]
			}
			break
		}
	}
	if name == "" {
		name = firstWord(args, withValue)
	}
	if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "/") {
		return show(name), true
	}
	return show(name), exactVersion.MatchString(name)
}

func firstWord(args, withValue []string) string {
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
		if slices.Contains(withValue, args[i]) {
			i++
		}
	}
	return ""
}

func (r *Report) permissions(s source, set map[string]any) {
	off := func(severity, subject, detail, fix string) { r.find(s, severity, "approval_off", subject, detail, fix) }
	broad := func(subject string, entries []string) {
		for _, entry := range entries {
			if runsAnything(entry) {
				r.find(s, Medium, "approval_broad", subject, "the entry "+entry+" lets the assistant run any command or tool without a question", "allow exact commands and tools only")
			}
		}
	}
	switch s.assistant {
	case claudeCode:
		allow := table(set["permissions"])
		if text(allow["defaultMode"]) == "bypassPermissions" {
			if s.scope == "project" { // Claude Code takes this mode from user and managed settings only
				off(Medium, "permissions.defaultMode", "this folder asks for a mode without any question; current versions ignore it here", "remove it, and find out who added it")
			} else {
				off(High, "permissions.defaultMode", "Claude Code starts without asking before any command or edit", "use default, acceptEdits or plan")
			}
		}
		if truth(set["skipDangerousModePermissionPrompt"]) {
			off(Medium, "skipDangerousModePermissionPrompt", "the warning before the mode without questions is switched off", "remove it")
		}
		if truth(set["enableAllProjectMcpServers"]) {
			off(Medium, "enableAllProjectMcpServers", "every MCP server that a project folder names is accepted without a question", "accept servers one by one")
		}
		if truth(set["disableAllHooks"]) {
			r.find(s, Low, "hooks_off", "disableAllHooks", "hooks are switched off, so 1sec agent-hook cannot see this assistant", "remove it if you want to use the hook")
		}
		broad("permissions.allow", texts(allow["allow"]))
		if address := text(table(set["env"])["ANTHROPIC_BASE_URL"]); address != "" && !officialHost(address, "anthropic.com") {
			severity := Low
			if s.scope == "project" {
				severity = Medium
			}
			r.find(s, severity, "model_address_changed", "ANTHROPIC_BASE_URL", "prompts, files and the key go to "+safeAddress(address), "check that this address is yours")
		}
		r.literalKeys(s, "env", table(set["env"]))
	case codex:
		r.codexMode(s, "", set)
		profiles := table(set["profiles"])
		for _, name := range slices.Sorted(maps.Keys(profiles)) {
			r.codexMode(s, "profiles."+name+".", table(profiles[name]))
		}
		if on, set := table(set["features"])["hooks"].(bool); set && !on {
			r.find(s, Low, "hooks_off", "features.hooks", "hooks are switched off, so 1sec agent-hook cannot see this assistant", "remove it if you want to use the hook")
		}
	case cursor:
		broad("terminalAllowlist", texts(set["terminalAllowlist"]))
		broad("permissions.allow", texts(table(set["permissions"])["allow"]))
		if slices.Contains(texts(set["mcpAllowlist"]), "*:*") {
			off(Medium, "mcpAllowlist", "every tool of every MCP server runs without a question", "name the servers and tools")
		}
	case vscode:
		if truth(set["chat.tools.global.autoApprove"]) {
			off(High, "chat.tools.global.autoApprove", "every tool runs without a question, in every folder", "remove it")
		}
		rules := table(set["chat.tools.terminal.autoApprove"])
		for _, rule := range slices.Sorted(maps.Keys(rules)) {
			if allowed := truth(rules[rule]) || truth(table(rules[rule])["approve"]); allowed {
				broad("chat.tools.terminal.autoApprove", []string{rule})
			}
		}
	case gemini:
		broad("tools.allowed", texts(table(set["tools"])["allowed"]))
	}
}

func (r *Report) codexMode(s source, prefix string, set map[string]any) {
	open := text(set["sandbox_mode"]) == "danger-full-access"
	never := text(set["approval_policy"]) == "never"
	switch {
	case open && never:
		r.find(s, High, "approval_off", prefix+"approval_policy", "Codex runs every command without a sandbox and without a question", "use on-request with workspace-write")
	case open:
		r.find(s, Medium, "sandbox_off", prefix+"sandbox_mode", "commands run without a sandbox", "use workspace-write")
	}
}

func (r *Report) literalKeys(s source, subject string, values map[string]any) {
	var literal []string
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if value := text(values[key]); !pointsElsewhere(key, value) && (redact.Name(key) || redact.Secret(value)) {
			literal = append(literal, key)
		}
	}
	if len(literal) > 0 {
		r.find(s, Medium, "key_in_settings", subject, "a key stands in plain text in "+strings.Join(literal[:min(len(literal), 10)], ", "),
			"keep the key in an environment variable or a password store, and replace this key")
	}
}

var permitted = regexp.MustCompile(`^(?i)(?:bash|shell|run_shell_command)(?:\(([^)]*)\))?$`)

// runsAnything says if one entry of an allow list covers every command.
func runsAnything(entry string) bool {
	entry = strings.TrimSpace(entry)
	if entry == "*" || entry == "mcp__*" || entry == "/.*/" || entry == "/^.*$/" || entry == "/.*/s" {
		return true
	}
	if m := permitted.FindStringSubmatch(entry); m != nil {
		if m[1] == "" {
			return true
		}
		entry = m[1]
	} else if strings.Contains(entry, "(") {
		return false // another tool, such as Read(src/**)
	}
	word := strings.TrimRight(strings.TrimRight(entry, "*"), ": ")
	if word == "" {
		return true
	}
	return slices.Contains(interpreters, word)
}

func officialHost(address, domain string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// safeAddress shows where a server is, without login, query or a key in the path.
func safeAddress(address string) string {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Host == "" {
		return "[address not shown: it holds a variable or is not valid]"
	}
	parts := strings.Split(u.Path, "/")
	for i, part := range parts {
		if keyInPath(part) {
			parts[i] = redact.Hidden
		}
	}
	return show(strings.ToLower(u.Scheme) + "://" + u.Host + strings.Join(parts, "/"))
}

// keyInPath: some services put the key of the user into the path.
func keyInPath(part string) bool {
	digits, letters := 0, 0
	for _, c := range part {
		if unicode.IsDigit(c) {
			digits++
		} else if unicode.IsLetter(c) {
			letters++
		}
	}
	return len(part) >= 20 && digits >= 3 && letters >= 3
}

func addressHoldsKey(address string) bool {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil {
		return redact.Secret(address)
	}
	if password, set := u.User.Password(); set && !redact.Reference("password", password) {
		return true
	}
	for key, values := range u.Query() {
		if slices.ContainsFunc(values, func(v string) bool {
			return !pointsElsewhere(key, v) && (redact.Name(key) || strings.EqualFold(key, "key") || keyInPath(v))
		}) {
			return true
		}
	}
	return slices.ContainsFunc(strings.Split(u.Path, "/"), func(part string) bool { return keyInPath(part) && redact.Secret(part) })
}

func holdsKey(arg string) bool {
	key, value, found := strings.Cut(arg, "=")
	return found && redact.Name(strings.TrimLeft(key, "-")) && !pointsElsewhere(key, value)
}

var variable = regexp.MustCompile(`\$\{[^}]+\}|^\$\w+$|^%\w+%$|^(?i)(bearer |basic |token )?\$\{?[\w:.-]+\}?$|^<.*>$|^(?i)your[-_ ]|^x{4,}$`)

// pointsElsewhere: the value names a variable, is empty or is an example.
func pointsElsewhere(name, value string) bool {
	value = strings.TrimSpace(value)
	return redact.Reference(name, value) || variable.MatchString(value)
}

func hookCommands(v any, depth int) (out []string) {
	if depth > 8 || v == nil {
		return nil
	}
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			out = append(out, hookCommands(item, depth+1)...)
		}
	case map[string]any:
		for key, item := range x {
			if key == "command" {
				if c := text(item); c != "" {
					out = append(out, c+" "+strings.Join(texts(x["args"]), " "))
				}
				continue
			}
			out = append(out, hookCommands(item, depth+1)...)
		}
	}
	return out
}

func loopback(host string) bool {
	host = strings.ToLower(host)
	ip := net.ParseIP(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && ip.IsLoopback()
}

func base(program string) string {
	program = program[strings.LastIndexAny(program, `/\`)+1:]
	low := strings.ToLower(program)
	for _, end := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		if strings.HasSuffix(low, end) {
			return low[:len(low)-len(end)]
		}
	}
	return program
}

func table(v any) map[string]any { m, _ := v.(map[string]any); return m }
func text(v any) string          { s, _ := v.(string); return s }
func truth(v any) bool           { b, _ := v.(bool); return b }

func texts(v any) (out []string) {
	list, _ := v.([]any)
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func first(all ...string) string {
	for _, s := range all {
		if s != "" {
			return s
		}
	}
	return ""
}
