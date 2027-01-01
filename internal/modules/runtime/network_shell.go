package runtime

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A shell that somebody else controls gets its commands from the network. Bash
// opens a connection by itself through /dev/tcp, which health checks use too:
// they open it, send a line or look at the answer, and run nothing of it. So
// this follows what comes out of a connection, through pipes, files and
// variables, to the program that gets it.

type netUse int

const (
	netQuiet    netUse = iota
	netFile            // a file is sent
	netSecret          // a file with keys or passwords is sent
	netProgram         // a program that health checks do not use is connected
	netCommands        // what comes from the connection is run
)

// carries says what is at the other end of a file number.
type carries int

const (
	network carries = 1 << iota
	away            // through /dev/tcp to another computer
)

var (
	shellDevice     = regexp.MustCompile(`/dev/(tcp|udp)\b|/dev/\$|\$\{?\w+\}?/(tcp|udp)/|/inet/(tcp|udp)/`)
	plainAwk        = regexp.MustCompile(`^(\S*/)?[gmn]?awk\s`)
	namesProgram    = regexp.MustCompile(`^\s*(?:which|command\s+-v|type\s+-[pP])\s+(\S+)\s*$`)
	relaysFile      = regexp.MustCompile(`(?i)\b(file|open|gopen|exec|system):`)
	nearHost        = regexp.MustCompile(`\s(localhost|127\.[\d.]+|::1|-\w*[Ul]\w*)(\s|$)`)
	networkProgram  = regexp.MustCompile(`\b(nc|ncat|netcat|telnet|socat|s_client|ztcp)\b`)
	plainText       = strings.NewReplacer(`"`, "", `'`, "", `\`, "")
	nearDevice      = regexp.MustCompile(`^/dev/(tcp|udp)/(localhost|127\.[\d.]+|0\.0\.0\.0|\[?::1\]?)/`)
	classicShell    = regexp.MustCompile(`(?:^|[\s;&|"'(=\x60])(?:\S*/)?(?:busybox\s+)?(?:ba|z|k|da|a|mk)?sh\s+(?:-\S+\s+)*-\w*i\b`)
	inputFromOutput = regexp.MustCompile(`(?:^|\D)0\s*[<>]&\s*1\b`)
	shellCall       = regexp.MustCompile(`^\s*(?:\S*/)?(?:ba|z|k|da|a|mk)?sh\s+(?:-\S+\s+)*-\w*c\s+`)
	variable        = regexp.MustCompile(`\$\{?[!#]?(\w+|[@*])`)
	expansion       = regexp.MustCompile(`\$(?:(\w+|[@*])|\{(\w+)(?:\[[^\]]*\])?(?:(:?[-=]|[:%#/^,@?+])([^{}]*))?\})`)
	assignment      = regexp.MustCompile(`^([A-Za-z_]\w*)(\[[^\]=]*\])?(\+)?=`)
	arrayName       = regexp.MustCompile(`^[A-Za-z_]\w*(\[[^\]=]*\])?\+?=$`)
	functionName    = regexp.MustCompile(`^[\w.:@+-]+$`)
	emptyBrackets   = regexp.MustCompile(`^[ \t]*\(\s*\)\s*`)
	descriptor      = regexp.MustCompile(`^(?:/dev/fd/|/proc/(?:self|\$\$)/fd/)?(\d{1,3})-?$`)
	codeThatRuns    = regexp.MustCompile(`(?i)\b(exec[lv]?[pe]{0,2}|execfile|eval|system|popen|subprocess|spawn\w*|pickle|marshal|runpy|qx|loadstring|dofile)\b(\s*[(.$@"'<]|\s+\w)|\beval\s*($|[;}])|\x60`)
	codeInCode      = regexp.MustCompile(`(^-\w+|[;\n{:])\s*(\$[\w({]|\x60)`) // a statement that comes from a variable
	secretFile      = regexp.MustCompile(`/etc/(shadow|gshadow|sudoers)|\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.(aws|kube|gnupg|docker)/|[\w*-]\.(pem|key|kdbx)\b|\.(netrc|pgpass|git-credentials|npmrc|pypirc|vault-token)\b|(^|[/\s])\.env\b|/serviceaccount/token|/proc/[^/\s]+/environ|/etc/kubernetes/\S*\.conf|\.keytab\b`)
	secretName      = regexp.MustCompile(`(?i)\$\{?\w*(secret|passw|private_?key|access_?key|api_?key|token)`)
	signInText      = regexp.MustCompile(`(?i)auth|login|\buser\b|\bpass\b`)
	startsAgain     = regexp.MustCompile(`\.ssh/authorized_keys|(^|/)\.(bashrc|bash_profile|bash_login|profile|zshrc|zprofile|kshrc|xinitrc)$|^/etc/(cron|profile|bash\.bashrc|ld\.so\.preload|systemd/|init|sudoers|rc\.local|(passwd|shadow)$)|/var/spool/cron|\.config/(autostart|systemd)/`)
	notNumbers      = regexp.MustCompile(`[<>]&|/dev/|/tmp/|\b(sh|bash|dash|zsh|ksh|eval|exec|nc|ncat|socat|python\d*|perl)\b`)

	// A socket whose text is run as a command.
	socketCommands = regexp.MustCompile(`(?i)\b(recv|makefile)\(.*\b(exec|eval|popen|subprocess\.\w+|system|check_output|call|run)\s*\(\s*\[?\s*[^"'\[\]\s)]|` +
		`\b(exec|eval|popen|system|check_output|call|run)\s*\(\s*\[?\s*[^"'\[\]\s)].*\b(recv|makefile)\(`)

	shellPrograms = words("sh bash zsh ksh dash ash mksh fish csh tcsh rbash pwsh")
	interpreters  = words("python perl ruby node nodejs php lua tclsh")
	// They look at an answer, or make and send a text.
	readsAnswer = words(": true false echo printf cat tac head tail grep egrep fgrep rg sed awk gawk mawk cut tr wc read mapfile readarray test [ [[ sleep jq yq sort uniq tee dd xxd od hexdump strings column fold less more nl paste bc dc comm join rev xmllint iconv base64 base32 openssl gzip gunzip zcat cmp diff md5sum sha1sum sha256sum logger date expr let wait kill exit return break continue set unset")
	sendsText   = words(": true false echo printf cat head tail grep egrep fgrep sed awk gawk mawk cut tr wc test [ [[ sleep jq sort uniq tee dd xxd base64 base32 openssl gzip bzip2 xz zstd zip tar date logger uptime df free nproc hostname expr kill exit return break continue set unset")
	sendsFiles  = words("cat head tail tee dd xxd base64 base32 openssl gzip bzip2 xz zstd zip tar sort sed")
	// What they read comes out again.
	showsFiles = words("cat tac head tail tee dd xxd od hexdump strings base64 base32 gzip bzip2 xz zstd zip tar sort uniq sed awk gawk mawk cut tr grep egrep fgrep rg jq yq nl paste rev fold column less more")
	// Their first word is a pattern or a program, not a file.
	firstIsCode = words("sed awk gawk mawk grep egrep fgrep rg jq yq tr")
	// A shell runs what these variables hold.
	shellHooks = words("PROMPT_COMMAND BASH_ENV PS1 PS4")
)

func words(s string) []string { return strings.Fields(s) }

// shellThroughSocket reports a one-line program that hands a shell to a socket.
func shellThroughSocket(line string) bool {
	return inlineSocket.MatchString(line) && (shellHandover.MatchString(line) || socketCommands.MatchString(line))
}

// networkFlow says what a command line does with its connections.
func networkFlow(line string) netUse {
	device, program := shellDevice.MatchString(line), networkProgram.MatchString(line)
	if !device && strings.ContainsAny(line, `"'\`) {
		plain := plainText.Replace(line)
		device, program = shellDevice.MatchString(plain), program || networkProgram.MatchString(plain)
	}
	if !device && !program {
		return netQuiet
	}
	// Command lines of the system carry no quotes, so everything behind -c is the script.
	for {
		at := shellCall.FindStringIndex(line)
		if at == nil || strings.ContainsAny(line[at[1]:at[1]+min(1, len(line)-at[1])], `"'`) {
			break
		}
		line = line[at[1]:]
	}
	f := &netFlow{fds: map[string]carries{}, pipes: map[string]bool{}, files: map[string]bool{}, from: map[string]bool{}, hidden: map[string]bool{},
		values: map[string]string{"SHELL": "/bin/sh", "BASH": "/bin/bash", "0": "bash"}, functions: map[string]*shellNode{}, budget: 100*len(line) + 20000}
	if plainAwk.MatchString(line) { // its program has lost its quotes
		f.awk(line, 0, 0, 0)
	}
	script := parseShell(line)
	for range 2 { // a named pipe is often read before the line that fills it
		f.list(script, 0, 0, 0)
		for name := range f.files {
			if !f.pipes[name] {
				delete(f.files, name)
			}
		}
		clear(f.fds)
	}
	if f.budget < 0 { // nobody writes such a line for ordinary work
		f.found(netProgram)
	}
	// The usual writing of such a shell counts also where its parts stand in
	// another order than a shell would read them.
	if device && (f.worst > netQuiet && classicShell.MatchString(line) || inputFromOutput.MatchString(line)) {
		return netCommands
	}
	return f.worst
}

// netFlow remembers what a script has connected and what came from there.
type netFlow struct {
	worst  netUse
	fds    map[string]carries // open connections by number or {name}
	pipes  map[string]bool    // named pipes
	files  map[string]bool    // files with text from a connection
	from   map[string]bool    // variables with text from a connection
	hidden map[string]bool    // variables with keys or passwords
	values map[string]string  // variables with a known text
	budget int                // stops a line that is made to take long

	functions map[string]*shellNode
	calls     int
	secretIn  bool // what is read now holds keys or passwords
	shows     bool // what was looked at last does
	waiting   bool // a shell started with coproc gets its commands later
}

func (f *netFlow) found(use netUse) { f.worst = max(f.worst, use) }

// script follows a text that a shell runs, and says whether its output comes
// from a connection.
func (f *netFlow) script(text string, in, out carries, depth int) carries {
	if f.budget -= 64 + 6*len(text); f.budget < 0 || depth > 16 {
		f.found(netProgram)
		return 0
	}
	fds := f.fds
	f.fds = map[string]carries{}
	for k, v := range fds {
		f.fds[k] = v
	}
	defer func() { f.fds = fds }()
	return f.list(parseShell(text), in, out, depth+1)
}

func (f *netFlow) list(lines [][]*shellNode, in, out carries, depth int) (result carries) {
	secretIn, shows := f.secretIn, false
	for _, line := range lines {
		f.fds["0"], f.fds["1"] = f.fds["0"]|in, f.fds["1"]|out
		in, out = f.fds["0"], f.fds["1"]   // exec may have changed them
		ends := make([]carries, len(line)) // where the output of each goes in the end
		ends[len(line)-1] = out
		for i := len(line) - 1; i > 0; i-- {
			if f.counts(line[i]) {
				continue
			}
			if ends[i-1] = f.sink(line[i]); ends[i-1] == 0 {
				ends[i-1] = ends[i]
			}
		}
		from := in
		for i, node := range line {
			from = f.node(node, from, ends[i], i > 0, depth)
			f.secretIn = f.shows // for the next one
		}
		f.secretIn, shows = secretIn, shows || f.shows
		result |= from
		in, out = f.fds["0"], f.fds["1"]
	}
	f.shows = shows
	return result
}

// counts reports a command that gives a number or nothing for what it reads.
func (f *netFlow) counts(n *shellNode) bool {
	_, args := f.program(n)
	if len(args) == 0 {
		return false
	}
	name := path.Base(args[0].text)
	return name == "wc" || strings.HasSuffix(name, "sum") || strings.HasSuffix(name, "grep") && slices.ContainsFunc(args[1:], func(w shellWord) bool {
		return !strings.HasPrefix(w.text, "--") && strings.HasPrefix(w.text, "-") && strings.ContainsAny(w.text, "cq")
	})
}

// sink says which connection gets what a command of a pipe reads.
func (f *netFlow) sink(n *shellNode) carries {
	_, args := f.program(n)
	if isNetworkProgram(args) {
		return network
	}
	if len(args) > 0 && path.Base(args[0].text) == "tee" {
		for _, a := range args[1:] {
			if isDevice(a.text) {
				return f.target(a.text)
			}
		}
	}
	if len(n.redirects) == 0 {
		return 0
	}
	return f.opened(n, 0, 0, 0)["1"]
}

// target says what a file name stands for.
func (f *netFlow) target(name string) carries {
	switch {
	case isDevice(name):
		if nearDevice.MatchString(name) {
			return network
		}
		return network | away
	case f.filled(name):
		return network
	case name == "/dev/stdin":
		return f.fds["0"]
	case strings.HasPrefix(name, "/dev/fd/"), strings.HasPrefix(name, "/proc/") && strings.Contains(name, "/fd/"):
		return f.fds[name[strings.LastIndex(name, "/")+1:]]
	}
	return 0
}

// opened follows the redirections of a command.
func (f *netFlow) opened(n *shellNode, in, out carries, depth int) map[string]carries {
	fds := map[string]carries{}
	for k, v := range f.fds {
		fds[k] = v
	}
	fds["0"], fds["1"] = in, out
	for _, r := range n.redirects {
		text := f.known(r.target.text)
		var what carries
		switch m := descriptor.FindStringSubmatch(text); {
		case strings.HasSuffix(r.sign, "&") && m != nil:
			what = fds[m[1]]
		case strings.HasSuffix(r.sign, "&") && strings.HasPrefix(text, "$"):
			for _, v := range fds { // a number that is not known here
				what |= v
			}
			if name := variable.FindStringSubmatch(text); name != nil && fds[name[1]] != 0 {
				what = fds[name[1]]
			}
		case r.sign == "<<<":
			what = f.carried(r.target, 0, depth)
		case r.sign[0] == '>' && strings.HasPrefix(text, ">(") && len(r.target.scripts) > 0:
			if f.budget -= 64 + 6*len(text); f.budget > 0 {
				for _, line := range parseShell(r.target.scripts[0]) {
					if what |= f.sink(line[0]); what == 0 {
						what = f.opened(line[len(line)-1], 0, 0, 0)["1"]
					}
				}
			}
		case len(r.target.scripts) > 0 && depth > 0:
			what = f.carried(r.target, 0, depth)
		default:
			what = f.target(text)
			if r.sign[0] == '>' && !isDevice(text) && !strings.HasPrefix(text, "/dev/fd/") {
				what = 0
			}
		}
		fds[r.number] = what
		if r.both {
			fds["2"] = what
		}
	}
	return fds
}

// known puts in the variables whose text is known.
func (f *netFlow) known(text string) string {
	if !strings.Contains(text, "$") || len(text) > longestText || f.budget < 0 {
		return text
	}
	size := len(text)
	return expansion.ReplaceAllStringFunc(text, func(m string) string {
		part := expansion.FindStringSubmatch(m)
		v, ok := f.values[part[1]+part[2]]
		if !ok && strings.HasSuffix(part[3], "-") || part[3] == ":=" || part[3] == "=" {
			if f.from[part[2]] {
				return m
			}
			v, ok = part[4], true
		}
		if size += len(v); !ok || size > longestText {
			return m
		}
		f.budget -= len(v)
		return v
	})
}

// longestText is how much of a text is followed.
const longestText = 4096

// assign notes what a variable holds.
func (f *netFlow) assign(w shellWord, in carries, depth int) {
	m := assignment.FindStringSubmatch(w.text)
	name, more := m[1], m[2] != "" || m[3] != ""
	what := f.carried(w, in, depth)
	if what != 0 && slices.Contains(shellHooks, name) {
		f.found(netCommands)
	}
	f.from[name] = what != 0 || more && f.from[name]
	f.hidden[name] = f.shows || more && f.hidden[name]
	text := f.known(w.text[len(m[0]):])
	if m[3] != "" {
		text = f.values[name] + text
	}
	if f.from[name] || m[2] != "" || len(text) > longestText {
		delete(f.values, name)
	} else {
		f.values[name] = text
	}
}

// carried says whether a word holds text from a connection.
func (f *netFlow) carried(w shellWord, in carries, depth int) (result carries) {
	shows := false
	for _, s := range w.scripts {
		f.shows = false
		if inner, ok := strings.CutPrefix(strings.TrimSpace(s), "<"); ok && len(inner) < longestText && !strings.HasPrefix(inner, "(") && !strings.ContainsAny(inner, ";|&\n") {
			result |= f.opened(&shellNode{redirects: []redirect{{number: "0", sign: "<", target: shellWord{text: strings.Trim(strings.TrimSpace(inner), `"'`)}}}}, 0, 0, 0)["0"] // $(<file)
			if strings.HasPrefix(strings.TrimSpace(inner), "&") {
				result |= f.fds[strings.Trim(inner, "& ")]
			}
			shows = shows || secretFile.MatchString(inner)
		}
		result |= f.script(s, in, 0, depth)
		shows = shows || f.shows
	}
	if !w.raw && strings.Contains(w.text, "$") && (len(f.from) > 0 || len(f.hidden) > 0) {
		for _, m := range variable.FindAllStringSubmatch(w.text, 50) {
			if f.from[m[1]] {
				result |= network
			}
			shows = shows || f.hidden[m[1]]
		}
	}
	f.shows = shows
	return result
}

// node follows one command of a pipe and says whether its output comes from a
// connection.
func (f *netFlow) node(n *shellNode, in, out carries, fromPipe bool, depth int) carries {
	f.shows = false
	f.budget -= 16 + 60*max(0, len(f.fds)-8)
	for _, w := range n.args {
		f.budget -= 3 * len(w.text)
	}
	if f.budget < 0 || depth > 60 {
		f.found(netProgram)
		return 0
	}
	fds := f.opened(n, in, out, depth+1)
	in, out = fds["0"], fds["1"]
	secretIn := f.secretIn
	defer func() { f.secretIn = secretIn }()
	for _, r := range n.redirects {
		if r.number == "0" {
			f.secretIn = r.sign == "<" && secretFile.MatchString(f.known(r.target.text)) || r.sign == "<<<" && f.carried(r.target, 0, depth+1)|1 != 0 && f.shows
		}
	}
	if n.inside != nil {
		if n.function != "" {
			f.functions[n.function] = n
		}
		result := f.within(fds, func() carries { return f.list(n.inside, in, out, depth+1) })
		if in != 0 && result == 0 {
			result = in
		}
		if n.function != "" { // it runs when it is called
			f.shows = false
			return 0
		}
		f.written(n, result, depth)
		return result
	}

	set, args := f.program(n)
	for _, w := range set {
		f.assign(w, in, depth)
	}
	f.shows = false
	if len(args) == 0 {
		if n.exec {
			if in != 0 && f.fds["0"] == 0 {
				f.found(netProgram)
				if out != 0 {
					f.found(netCommands)
				}
			}
			for k, v := range fds {
				f.fds[k] = v
			}
		}
		return 0
	}

	name := strings.ToLower(path.Base(args[0].text))
	if plain := strings.TrimRight(name, "0123456789."); slices.Contains(interpreters, plain) {
		name = plain // python3.12
	}
	rest := args[1:]
	texts := make([]string, len(rest))
	var given carries // what the arguments hold
	secret := false   // keys or passwords come out of it
	for i, w := range rest {
		texts[i] = f.known(w.text)
		given |= f.carried(w, in, depth)
		secret = secret || f.shows
		// A script inside quotes, for any program that may run or keep it.
		if w.quoted && !slices.Contains([]string{"grep", "egrep", "fgrep", "rg", "ag"}, name) && !slices.Contains(shellPrograms, name) &&
			(strings.Contains(w.text, "/dev/tcp/") || strings.Contains(w.text, "/dev/udp/")) {
			f.script(w.text, in, 0, depth)
		}
	}
	if f.carried(args[0], in, depth) != 0 || f.filled(f.known(args[0].text)) {
		f.found(netCommands)
	}
	for _, r := range n.redirects { // a text for its input
		if r.sign == "<<<" && (slices.Contains(shellPrograms, name) || name == "su" || strings.Contains(r.target.text, "/dev/tcp/") || strings.Contains(r.target.text, "/dev/udp/")) {
			f.script(r.target.text, 0, out, depth)
		}
	}
	secret = secret || slices.Contains(showsFiles, name) && !f.counts(n) && (f.secretIn || secretFile.MatchString(strings.Join(filesOf(name, texts), " "))) ||
		name == "openssl" && len(texts) > 0 && slices.Contains([]string{"enc", "base64", "rsa", "pkey", "ec", "pkcs8", "pkcs12"}, texts[0]) && (f.secretIn || secretFile.MatchString(strings.Join(texts, " ")))
	secret = secret && !slices.Contains(takesNumbers, name)
	f.shows = secret
	defer func() { f.shows = secret }()
	if n.coproc && isNetworkProgram(args) {
		f.fds["COPROC"] = network | away
	}
	f.waiting = f.waiting || n.coproc && slices.Contains(shellPrograms, name)
	if f.waiting && in|given != 0 && slices.ContainsFunc(n.redirects, func(r redirect) bool { return strings.Contains(r.target.text, "COPROC") }) {
		f.found(netCommands)
	}
	if body := f.functions[args[0].text]; body != nil {
		if f.calls > 6 {
			return 0
		}
		result := f.called(body, texts, rest, fds, in, out, fromPipe, depth)
		secret = f.shows
		f.written(n, result, depth)
		return result
	}
	if out&away != 0 && (name == "set" && len(rest) == 0 || slices.Contains([]string{"export", "declare", "typeset"}, name) && slices.Contains(texts, "-p")) {
		f.found(netProgram) // all settings
	}

	result := in | given
	switch {
	case slices.Contains(shellPrograms, name):
		f.shell(rest, in, out, depth)
	case slices.Contains(interpreters, name):
		f.interpreter(texts, in, out, given)
	case name == "eval":
		if given != 0 {
			f.found(netCommands)
		}
		return result | f.script(strings.Join(texts, " "), in, out, depth)
	case name == "source" || args[0].text == ".":
		if given != 0 || len(texts) > 0 && f.fileOf(texts[0], in) != 0 {
			f.found(netCommands)
		}
	case name == "su" || name == "script" && !strings.HasPrefix(args[0].text, "."):
		f.login(name, rest, in, out, depth)
	case name == "trap":
		if given != 0 {
			f.found(netCommands)
		} else if len(texts) > 1 {
			f.script(texts[0], 0, 0, depth)
		}
		return 0
	case name == "crontab" && slices.Contains(texts, "-") || name == "at" || name == "batch":
		if in != 0 {
			f.found(netCommands)
		}
	case name == "printf" && len(rest) > 1 && texts[0] == "-v":
		f.from[texts[1]], f.hidden[texts[1]] = given != 0, secret
		delete(f.values, texts[1])
		return 0
	case name == "read" || name == "mapfile" || name == "readarray":
		f.reads(name, texts, fds)
		return 0
	case name == "set":
		for _, v := range []string{"@", "*", "1", "2", "3"} {
			f.from[v] = given != 0
			delete(f.values, v)
		}
		if at := slices.Index(texts, "--"); at >= 0 && given == 0 {
			for i, text := range texts[at+1:] {
				f.values[strconv.Itoa(i+1)] = text
			}
		}
	case name == "for" || name == "select":
		if len(rest) > 0 {
			f.from[rest[0].text], f.hidden[rest[0].text] = given != 0, secret
			delete(f.values, rest[0].text)
			if all := strings.Join(texts[1:], " "); given == 0 && len(all) < longestText {
				f.values[rest[0].text] = all
			}
		}
		return 0
	case name == "export" || name == "local" || name == "declare" || name == "readonly" || name == "typeset":
		for _, w := range rest {
			if assignment.MatchString(w.text) {
				f.assign(w, in, depth)
			}
		}
		return 0
	case name == "mkfifo" || name == "mknod":
		for _, t := range texts {
			f.pipes[cleanName(t)] = true
		}
		return 0
	case name == "ztcp":
		f.fds["REPLY"] = network | away
		if at := slices.Index(texts, "-d"); at >= 0 && at+1 < len(texts) {
			f.fds[texts[at+1]] = network | away
		}
		return 0
	case name == "parallel" && len(rest) == 0 && in != 0:
		f.found(netCommands)
	case name == "xargs" || name == "parallel":
		f.each(rest, in)
	case name == "chmod":
		for _, t := range texts[min(1, len(texts)):] {
			if f.filled(t) && makesProgram.MatchString(strings.Join(texts, " ")) {
				f.found(netCommands)
			}
		}
	case name == "cp" || name == "mv" || name == "install" || name == "ln":
		for _, t := range texts {
			if f.filled(t) {
				f.fills(texts[len(texts)-1])
			}
		}
	case name == "awk" || name == "gawk" || name == "mawk":
		f.awk(strings.Join(texts, " "), in, out, depth)
	case name == "sed":
		if in != 0 && sedRuns(texts) {
			f.found(netCommands)
		}
	case isNetworkProgram(args):
		all := strings.Join(texts, " ")
		if !nearHost.MatchString(" "+all) && (f.secretIn || name == "socat" && relaysFile.MatchString(all) && secretFile.MatchString(strings.ReplaceAll(all, "cert=", "="))) {
			f.found(netSecret)
		}
		f.written(n, network, depth)
		return network
	}

	sends := out
	for i, t := range texts {
		source, from := strings.CutPrefix(t, "if=")
		target, to := strings.CutPrefix(t, "of=")
		switch {
		case name == "dd" && from:
			result |= f.target(source)
			in |= f.target(source)
		case name == "dd" && to, name == "tee" && !strings.HasPrefix(t, "-"):
			if !to {
				target = t
			}
			if isDevice(target) {
				sends |= f.target(target)
			} else if result != 0 {
				f.fills(target)
			}
		case result != 0 && i > 0 && (texts[i-1] == "-out" || texts[i-1] == "-o" || texts[i-1] == "--output"):
			f.fills(t)
		default:
			result |= f.target(t) & network
		}
	}
	f.written(n, result, depth)

	connected := n.connects(f) || fromPipe
	if in&away != 0 && connected && !slices.Contains(readsAnswer, name) && !harmlessCode(name, texts) {
		f.found(netProgram)
	}
	if sends&away != 0 {
		switch {
		case !slices.Contains(sendsText, name):
			f.found(netProgram)
		case secret:
			f.found(netSecret)
		case slices.Contains(sendsFiles, name) && hasFile(n, name, texts):
			f.found(netFile)
		case name == "echo" || name == "printf":
			if text := strings.Join(texts, " "); secretName.MatchString(text) && !signInText.MatchString(text) {
				f.found(netFile)
			}
		}
	}
	return result
}

var (
	makesProgram = regexp.MustCompile(`(^|\s)(\S*[+=][rwst]*x|\d*[1357]\d{0,2})\s`)
	takesNumbers = words("wc test [ [[ expr md5sum sha1sum sha256sum sha512sum cksum")

	// The texts of an awk program are shortened to "sh" or "x" before the others look at it.
	awkText    = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	awkShell   = regexp.MustCompile(`\b((ba|z|k|da)?sh|python\d*|perl)\b`)
	awkOwn     = regexp.MustCompile(`"\w*"\s*\|&?\s*getline`)
	awkRuns    = regexp.MustCompile(`\bsystem\s*\(\s*([^")\s]|"\w*"\s*[^)\s])|[^|]\|&?\s*("sh"|[A-Za-z_$(])`)
	awkReads   = regexp.MustCompile(`(\w+|"/inet[^"]*")\s*\|&?\s*getline`)
	awkSystem  = regexp.MustCompile(`\bsystem\s*\(\s*"((?:[^"\\]|\\.)*)"`)
	awkCommand = regexp.MustCompile(`\bsystem\s*\(\s*[^")\s]`)
)

// within runs a part of the script with other connections. What it opens stays open.
func (f *netFlow) within(fds map[string]carries, run func() carries) carries {
	saved, before := f.fds, map[string]carries{}
	for k, v := range fds {
		before[k] = v
	}
	f.fds = fds
	result := run()
	for k, v := range f.fds {
		if k != "0" && k != "1" && k != "2" && before[k] != v {
			saved[k] = v
		}
	}
	f.fds = saved
	return result
}

// called follows a function with the words that it gets.
func (f *netFlow) called(body *shellNode, texts []string, words []shellWord, fds map[string]carries, in, out carries, fromPipe bool, depth int) carries {
	f.calls++
	defer func() { f.calls-- }()
	type variable struct {
		from, hidden bool
		value        string
		known        bool
	}
	before := map[string]variable{}
	set := func(name string, v variable) {
		old := variable{from: f.from[name], hidden: f.hidden[name]}
		old.value, old.known = f.values[name]
		if _, ok := before[name]; !ok {
			before[name] = old
		}
		f.from[name], f.hidden[name] = v.from, v.hidden
		if delete(f.values, name); v.known && !v.from {
			f.values[name] = v.value
		}
	}
	var all variable
	for i, w := range words[:min(len(words), 9)] {
		from := f.carried(w, in, depth) != 0
		set(strconv.Itoa(i+1), variable{from: from, hidden: f.shows, value: texts[i], known: true})
		all.from, all.hidden = all.from || from, all.hidden || f.shows
	}
	set("@", all)
	set("*", all)
	copied := *body
	copied.function = ""
	result := f.within(fds, func() carries { return f.node(&copied, in, out, fromPipe, depth+1) })
	for name, old := range before {
		set(name, old)
	}
	return result
}

// filesOf leaves out the word that is a pattern or a program.
func filesOf(name string, args []string) []string {
	if slices.Contains(firstIsCode, name) {
		for i, a := range args {
			if !strings.HasPrefix(a, "-") {
				return args[i+1:]
			}
		}
	}
	return args
}

// login follows su and script, which start a shell or one command.
func (f *netFlow) login(name string, args []shellWord, in, out carries, depth int) {
	files := 0
	for i, w := range args {
		switch {
		case w.text == "--command" || strings.HasPrefix(w.text, "-") && !strings.HasPrefix(w.text, "--") && strings.HasSuffix(w.text, "c"):
			if i+1 < len(args) && args[i+1].quoted {
				if f.carried(args[i+1], in, depth) != 0 {
					f.found(netCommands)
				}
				f.script(args[i+1].text, in, out, depth)
			} else if i+1 < len(args) {
				command := args[i+1:]
				if last := len(command) - 1; name == "script" && last > 0 && strings.HasPrefix(command[last].text, "/") {
					command = command[:last] // the file for the record
				}
				f.node(&shellNode{args: command}, in, out, true, depth+1)
			}
			return
		case strings.HasPrefix(w.text, "-"):
		case name == "script":
			if files++; files == 2 { // script file command
				f.node(&shellNode{args: args[i:]}, in, out, true, depth+1)
				return
			}
		}
	}
	f.shell(nil, in, out, depth)
}

func (f *netFlow) awk(code string, in, out carries, depth int) {
	for _, m := range awkSystem.FindAllStringSubmatch(code, 20) {
		f.script(unescape.Replace(m[1]), in, out, depth)
	}
	if strings.Contains(code, "/inet/") {
		sources := map[string]bool{}
		for _, m := range awkReads.FindAllStringSubmatch(code, 50) {
			sources[m[1]] = true
		}
		if len(sources) > 1 || awkCommand.MatchString(code) { // what it reads is a command that it starts
			f.found(netCommands)
		}
	}
	if in == 0 {
		return
	}
	code = awkText.ReplaceAllStringFunc(code, func(s string) string {
		if awkShell.MatchString(s) {
			return `"sh"`
		}
		return `"x"`
	})
	if awkRuns.MatchString(awkOwn.ReplaceAllString(code, "")) {
		f.found(netCommands)
	}
}

// sedRuns reports a sed script that starts a program: the command e, or s with the flag e.
func sedRuns(args []string) bool {
	given := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--expression="):
			if given = true; sedCommands(a[len("--expression="):]) {
				return true
			}
		case a == "--expression", strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "e"):
			if given, i = true, i+1; i < len(args) && sedCommands(args[i]) {
				return true
			}
		case strings.HasPrefix(a, "-"):
		case !given:
			return sedCommands(a)
		}
	}
	return false
}

func sedCommands(s string) bool {
	at := 0
	part := func(end byte) { // up to the next end
		for at < len(s) && s[at] != end {
			if s[at] == '\\' {
				at++
			}
			at++
		}
		at++
	}
	for at < len(s) {
		c := s[at]
		at++
		switch {
		case c == '/':
			part('/')
		case c == '\\' && at < len(s):
			end := s[at]
			at++
			part(end)
		case c == 'e':
			return true
		case (c == 's' || c == 'y') && at < len(s):
			end := s[at]
			at++
			part(end)
			part(end)
			for c == 's' && at < len(s) && strings.IndexByte("gpiIMme0123456789", s[at]) >= 0 {
				if s[at] == 'e' {
					return true
				}
				at++
			}
			if c == 's' && at < len(s) && s[at] == 'w' {
				part('\n')
			}
		case strings.IndexByte("aicrRwW", c) >= 0:
			part('\n')
		case strings.IndexByte(":btT", c) >= 0:
			for at < len(s) && s[at] != ';' && s[at] != '\n' && s[at] != '}' {
				at++
			}
		}
	}
	return false
}

// shell follows a shell that is started.
func (f *netFlow) shell(args []shellWord, in, out carries, depth int) {
	open := false // it talks with whoever is connected
	for i := 0; i < len(args); i++ {
		w := args[i]
		text := f.known(w.text)
		switch {
		case text == "-" || text == "--":
		case strings.HasPrefix(text, "--"):
			if (text == "--rcfile" || text == "--init-file") && i+1 < len(args) {
				i++
				if f.carried(args[i], in, depth)|f.fileOf(f.known(args[i].text), in) != 0 {
					f.found(netCommands)
				}
			}
		case strings.HasPrefix(text, "-") || strings.HasPrefix(text, "+"):
			if strings.Contains(text, "c") {
				if i+1 == len(args) {
					return
				}
				code := args[i+1]
				if f.carried(code, in, depth) != 0 || f.filled(f.known(code.text)) {
					f.found(netCommands)
				}
				if code.quoted {
					f.script(code.text, in, out, depth)
					return
				}
				// Without quotes the rest is the script, and its redirections are those of the command.
				f.node(&shellNode{args: args[i+1:]}, in, out, true, depth+1)
				return
			}
			if strings.Contains(text, "s") {
				if in != 0 || out != 0 {
					f.found(netCommands)
				}
				return
			}
			open = open || strings.Contains(text, "i")
			if strings.HasSuffix(strings.ToLower(text), "o") {
				i++
			}
		default: // a script
			if f.carried(w, in, depth)|f.fileOf(text, in) != 0 || open && in|out != 0 {
				f.found(netCommands)
			} else if (in|out)&away != 0 {
				f.found(netProgram)
			}
			return
		}
	}
	if in != 0 || out != 0 {
		f.found(netCommands)
	}
}

// fileOf says what is in a file that a program is given to run.
func (f *netFlow) fileOf(name string, in carries) carries {
	if name == "/dev/stdin" || name == "/dev/fd/0" || name == "/proc/self/fd/0" {
		return in
	}
	return f.target(name)
}

func (f *netFlow) interpreter(args []string, in, out, given carries) {
	for i, a := range args {
		switch {
		case a == "-":
		case strings.HasPrefix(a, "-"):
			if strings.ContainsAny(a, "ceErm") && !strings.HasPrefix(a, "--") || a == "--eval" || a == "--print" {
				code := strings.Join(args[i:], " ")
				if in|given != 0 && codeThatRuns.MatchString(code) || given != 0 && codeInCode.MatchString(code) {
					f.found(netCommands)
				}
				return
			}
			continue
		default:
			if f.fileOf(a, in) != 0 || given != 0 && i == 0 {
				f.found(netCommands)
			} else if (in|out)&away != 0 {
				f.found(netProgram)
			}
			return
		}
	}
	if in != 0 {
		f.found(netCommands)
	} else if out&away != 0 {
		f.found(netProgram)
	}
}

// harmlessCode is a short program that stands in the command line, where its
// own rules have looked at it.
func harmlessCode(name string, args []string) bool {
	return slices.Contains(interpreters, name) || slices.Contains(shellPrograms, name) || name == "xargs" || name == "parallel" ||
		name == "eval" || name == "source" || name == "." || isNetworkName(name) || len(args) == 0 && name == ""
}

// reads notes the variables that a shell fills from its input.
func (f *netFlow) reads(name string, args []string, fds map[string]carries) {
	in := fds["0"]
	withValue := "adnNptiu"
	if name != "read" {
		withValue = "dnOsuCc"
	}
	var names []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			names = append(names, a)
			continue
		}
		at := strings.IndexAny(a[1:], withValue) + 1 // -ru3 stands for -r -u 3
		if at == 0 {
			continue
		}
		value := a[at+1:]
		if value == "" && i+1 < len(args) {
			i++
			value = args[i]
		}
		switch a[at] {
		case 'a':
			names = append(names, value)
		case 'u':
			if in = fds[value]; strings.HasPrefix(value, "$") {
				for _, v := range fds {
					in |= v
				}
			}
		}
	}
	if names == nil {
		names = []string{"REPLY", "MAPFILE"}
	}
	for _, name := range names {
		f.from[name], f.hidden[name] = in != 0, f.secretIn
		delete(f.values, name)
	}
}

// each follows xargs, which starts a program for what it reads.
func (f *netFlow) each(args []shellWord, in carries) {
	if in == 0 {
		return
	}
	for i := 0; i < len(args); i++ {
		switch a := args[i].text; {
		case slices.Contains([]string{"-I", "-n", "-P", "-d", "-L", "-s", "-a", "-E", "-j"}, a):
			i++
		case strings.HasPrefix(a, "-"):
		default:
			name := path.Base(a)
			if strings.ContainsAny(a, "{}%") || slices.Contains(shellPrograms, name) || slices.Contains(interpreters, strings.TrimRight(name, "0123456789.")) ||
				name == "env" || name == "sudo" || name == "nohup" || name == "busybox" {
				f.found(netCommands)
			} else if in&away != 0 && !slices.Contains(readsAnswer, name) {
				f.found(netProgram)
			}
			return
		}
	}
}

// fills notes a file with text from a connection.
func (f *netFlow) fills(name string) {
	if f.files[cleanName(name)] = true; startsAgain.MatchString(name) {
		f.found(netProgram)
	}
	if !strings.HasPrefix(name, "/") && !strings.ContainsAny(name, "$~") { // the folder may change
		f.files["*/"+path.Base(name)] = true
	}
}

// filled reports such a file.
func (f *netFlow) filled(name string) bool {
	return len(f.files) > 0 && (f.files[cleanName(name)] || f.files["*/"+path.Base(name)])
}

// written notes the files that get text from a connection.
func (f *netFlow) written(n *shellNode, what carries, depth int) {
	for _, r := range n.redirects {
		text := f.known(r.target.text)
		if r.sign[0] == '>' && strings.HasPrefix(text, ">(") && len(r.target.scripts) > 0 {
			secretIn := f.secretIn
			f.secretIn = f.shows
			f.script(r.target.scripts[0], what, 0, depth)
			f.secretIn = secretIn
			continue
		}
		if r.sign[0] == '>' && (r.number == "1" || r.both) && !strings.HasPrefix(text, "/dev/") && !descriptor.MatchString(text) {
			if what != 0 {
				f.fills(text)
			} else if r.sign == ">" && !f.pipes[cleanName(text)] {
				delete(f.files, cleanName(text))
			}
		}
	}
}

// hasFile reports a command that reads a file, not only a line of text.
func hasFile(n *shellNode, name string, args []string) bool {
	for _, r := range n.redirects {
		if r.sign == "<" && r.target.text != "/dev/null" && !isDevice(r.target.text) {
			return true
		}
	}
	for i, a := range args {
		switch {
		case name == "tee" || a == "-" || a == "/dev/null":
		case name == "dd":
			if strings.HasPrefix(a, "if=") && a != "if=/dev/null" {
				return true
			}
		case name == "sed" && i == 0 || strings.HasPrefix(a, "-") && name != "tar":
		case (name == "head" || name == "tail") && strings.Trim(a, "0123456789") == "":
		default:
			return true
		}
	}
	return false
}

func isDevice(name string) bool {
	return strings.HasPrefix(name, "/dev/tcp/") || strings.HasPrefix(name, "/dev/udp/")
}

func isNetworkName(name string) bool {
	return slices.Contains([]string{"nc", "ncat", "netcat", "telnet", "socat", "nc.openbsd", "nc.traditional"}, name)
}

func isNetworkProgram(args []shellWord) bool {
	if len(args) == 0 {
		return false
	}
	name := path.Base(args[0].text)
	return isNetworkName(name) || name == "openssl" && len(args) > 1 && args[1].text == "s_client" ||
		name == "curl" && slices.ContainsFunc(args[1:], func(w shellWord) bool { return strings.HasPrefix(w.text, "telnet://") })
}

func cleanName(name string) string {
	if name == "" {
		return name
	}
	if rest, ok := strings.CutPrefix(name, "~/"); ok {
		name = "$HOME/" + rest
	}
	return path.Clean(name)
}

// connects reports a command that is itself tied to a connection.
func (n *shellNode) connects(f *netFlow) bool {
	for _, r := range n.redirects {
		text := f.known(r.target.text)
		if isDevice(text) || strings.HasSuffix(r.sign, "&") && text != "1" && text != "2" && text != "-" {
			return true
		}
	}
	return false
}

// named puts in the text of a variable that stands for a program.
func (f *netFlow) named(args []shellWord) []shellWord {
	if len(args[0].scripts) == 1 {
		if m := namesProgram.FindStringSubmatch(args[0].scripts[0]); m != nil {
			return append([]shellWord{{text: m[1]}}, args[1:]...)
		}
	}
	if strings.Contains(args[0].text, "$") && len(args[0].scripts) == 0 {
		if text := f.known(args[0].text); text != args[0].text {
			var all []shellWord
			for _, part := range strings.Fields(text) {
				all = append(all, shellWord{text: part})
			}
			if len(all) > 0 {
				return append(all, args[1:]...)
			}
		}
	}
	return args
}

// program takes off what stands before the name of the program.
func (f *netFlow) program(n *shellNode) (set, args []shellWord) {
	args = n.args
	for len(args) > 0 && assignment.MatchString(args[0].text) {
		set, args = append(set, args[0]), args[1:]
	}
	for steps := 0; len(args) > 0; steps++ {
		if steps < 4 {
			args = f.named(args)
		}
		withValue, skip, shell := "", 0, false
		switch path.Base(args[0].text) {
		case "exec":
			n.exec = true
			withValue = "a"
		case "sudo", "doas":
			withValue = "ughpCrtTD"
		case "timeout":
			withValue = "ks"
		case "nice", "ionice", "chrt", "taskset":
			withValue = "ncp"
		case "stdbuf":
			withValue = "ioe"
		case "env":
			withValue = "uC"
		case "flock":
			withValue, skip = "wE", 1
		case "chroot", "gosu", "su-exec":
			skip = 1
		case "docker", "podman", "nerdctl", "kubectl", "oc", "nsenter", "unshare", "lxc":
			at := slices.IndexFunc(args, func(w shellWord) bool { return slices.Contains(shellPrograms, path.Base(w.text)) })
			if at < 1 || args[at].quoted {
				return set, args
			}
			args = args[at:]
			continue
		case "coproc":
			n.coproc = true
		case "nohup", "setsid", "command", "builtin", "busybox", "toybox", "time", "unbuffer", "chronic", "strace", "proxychains", "proxychains4", "torsocks", "torify", "tsocks",
			"ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1", "ld-musl-x86_64.so.1", "ld-musl-aarch64.so.1",
			"!", "if", "then", "else", "elif", "do", "while", "until":
		default:
			return set, args
		}
		name := path.Base(args[0].text)
		args = args[1:]
		for len(args) > 0 {
			text := args[0].text
			switch {
			case strings.HasPrefix(text, "-") && len(text) > 1:
				shell = shell || (name == "sudo" || name == "doas") && (text == "--login" || text == "--shell" || strings.Trim(text, "-nHEPbSkAis") == "" && strings.ContainsAny(text, "is"))
				if len(text) == 2 && strings.Contains(withValue, text[1:]) && len(args) > 1 {
					args = args[1:]
				}
			case name == "env" && assignment.MatchString(text), name == "sudo" && assignment.MatchString(text):
			case name == "timeout" && strings.Trim(text, "0123456789.smhd") == "":
			case skip > 0:
				skip--
			default:
				text = ""
			}
			if text == "" {
				break
			}
			args = args[1:]
		}
		if len(args) == 0 && name == "env" { // it shows all settings
			return set, n.args[len(n.args)-1:]
		}
		if len(args) == 0 && shell {
			return set, []shellWord{{text: "sh"}}
		}
	}
	return set, args
}

// What follows reads the writing of a shell as far as it matters here. What is
// not clear counts as a command, because nothing may get lost.

type shellWord struct {
	text    string   // without quotes
	quoted  bool     // at least a part was in quotes
	raw     bool     // no variable in it is replaced
	scripts []string // of $(...), <(...) and `...`
}

type redirect struct {
	number string // "0", "1", or the name in {name}<
	sign   string // < > >> <> <& >& <<<
	both   bool   // errors too
	target shellWord
}

type shellNode struct {
	args      []shellWord
	redirects []redirect
	inside    [][]*shellNode // ( ), { }, loops and conditions
	function  string         // the name when inside is the body of a function
	exec      bool
	coproc    bool
}

type shellReader struct {
	text string
	at   int
	here []hereText
}

// hereText is a text that begins on the next line, <<END.
type hereText struct {
	node *shellNode
	at   int // which redirection
	end  string
	raw  bool // nothing in it is replaced
}

// parseShell returns the commands of a script, each a list of what is joined by pipes.
func parseShell(text string) [][]*shellNode {
	r := &shellReader{text: text}
	var all [][]*shellNode
	for r.at < len(r.text) {
		all = append(all, r.list(0, false)...)
	}
	return all
}

// {bash,-i} stands for "bash -i".
var braceList = regexp.MustCompile(`^\{[^{}]*,[^{}]*\}$`)

var shellOpens = map[string]string{"{": "}", "while": "done", "until": "done", "for": "done", "select": "done", "if": "fi", "case": "esac"}

// list reads commands until the end of a group.
func (r *shellReader) list(depth int, cases bool) (lines [][]*shellNode) {
	clause := cases // the next word is a pattern, not a command
	var line []*shellNode
	node := &shellNode{}
	endNode := func() {
		if len(node.args) > 0 || len(node.redirects) > 0 || node.inside != nil {
			line = append(line, node)
		}
		node = &shellNode{}
	}
	endLine := func() {
		if endNode(); len(line) > 0 {
			lines = append(lines, line)
		}
		line = nil
	}
	defer func() { endLine() }()
	for r.at < len(r.text) {
		c := r.text[r.at]
		next := byte(0)
		if r.at+1 < len(r.text) {
			next = r.text[r.at+1]
		}
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			r.at++
		case c == '\\' && next == '\n':
			r.at += 2
		case c == '#' && !clause && depth <= 30:
			if end := strings.IndexByte(r.text[r.at:], '\n'); end >= 0 {
				r.at += end
			} else {
				r.at = len(r.text)
			}
		case c == '\n' || c == ';':
			r.at++
			endLine()
			if c == '\n' {
				r.hereTexts()
			}
			clause = clause || cases && c == ';' && next == ';'
		case c == '&' && next == '>':
			r.at++
			r.redirect(node, "1", true)
		case c == '&':
			r.at++
			if next == '&' {
				r.at++
			}
			endLine()
		case c == '|':
			r.at++
			if next == '|' {
				r.at++
				endLine()
				break
			}
			if next == '&' {
				r.at++
			}
			endNode()
		case c == '(' && !clause:
			if depth <= 30 && len(node.args) == 1 && !node.args[0].quoted && functionName.MatchString(node.args[0].text) {
				if end := emptyBrackets.FindString(r.text[r.at:]); end != "" {
					r.at += len(end)
					node.function, node.args = node.args[0].text, nil
					break
				}
			}
			if depth <= 30 && next == '(' && len(node.args) == 0 && node.inside == nil {
				if end := closingParen(r.text, r.at+2); end+1 < len(r.text) && r.text[end+1] == ')' && !notNumbers.MatchString(r.text[r.at+2:end]) {
					node.args = []shellWord{{text: ":", scripts: innerScripts(r.text[r.at+2 : end])}} // (( a > b ))
					r.at = end + 2
					break
				}
			}
			r.at++
			if depth > 30 {
				break
			}
			if len(node.args) == 0 {
				function := node.function
				endNode()
				node.function = function
				node.inside = orEmpty(r.list(depth+1, false))
			} else { // a function, or a call in another language
				lines = append(lines, r.list(depth+1, false)...)
			}
		case cases && clause:
			if clause = false; strings.HasPrefix(r.text[r.at:], "esac") {
				break
			}
			if c == '(' {
				r.at++
			}
			r.at = min(closingParen(r.text, r.at)+1, len(r.text))
		case c == ')':
			r.at++
			if depth > 0 {
				return lines
			}
			endLine()
		case c == '<' && next == '(' || c == '>' && next == '(':
			node.args = append(node.args, r.word())
		case c == '<' || c == '>':
			number := "0"
			if c == '>' {
				number = "1"
			}
			r.redirect(node, number, false)
		default:
			start := r.at
			w := r.word()
			if r.at < len(r.text) && (r.text[r.at] == '<' || r.text[r.at] == '>') && r.at == start+len(w.text) {
				if digits := strings.Trim(w.text, "0123456789"); digits == "" && len(w.text) <= 3 {
					r.redirect(node, w.text, false)
					continue
				} else if strings.HasPrefix(w.text, "{") && strings.HasSuffix(w.text, "}") {
					r.redirect(node, strings.Trim(w.text, "{}"), false)
					continue
				}
			}
			if !w.quoted && len(node.args) == 0 {
				switch w.text {
				case "}", "done", "fi", "esac":
					if depth > 0 {
						return lines
					}
					continue
				case "do", "then", "else", "elif", "!", "time":
					continue
				}
				if w.text == "function" && depth <= 30 {
					for r.at < len(r.text) && r.text[r.at] == ' ' {
						r.at++
					}
					node.function = r.word().text
					r.at += len(emptyBrackets.FindString(r.text[r.at:]))
					for r.at < len(r.text) && strings.IndexByte(" \t\r\n", r.text[r.at]) >= 0 {
						r.at++
					}
					continue
				}
				if shellOpens[w.text] != "" && depth <= 30 {
					if w.text == "for" || w.text == "select" || w.text == "case" {
						head := &shellNode{args: []shellWord{{text: w.text}}}
						r.head(head)
						node.inside = append([][]*shellNode{{head}}, r.list(depth+1, w.text == "case")...)
					} else {
						node.inside = orEmpty(r.list(depth+1, false))
					}
					continue
				}
			}
			if node.inside != nil {
				endLine()
			}
			node.function = ""
			if !w.quoted && braceList.MatchString(w.text) {
				for _, part := range strings.Split(strings.Trim(w.text, "{}"), ",") {
					node.args = append(node.args, shellWord{text: part})
				}
			} else {
				node.args = append(node.args, w)
			}
		}
	}
	return lines
}

func orEmpty(lines [][]*shellNode) [][]*shellNode {
	if lines == nil {
		return [][]*shellNode{}
	}
	return lines
}

// head reads "x in a b c;" of a loop, and "x in" of a case.
func (r *shellReader) head(n *shellNode) {
	for r.at < len(r.text) {
		switch c := r.text[r.at]; {
		case c == ' ' || c == '\t':
			r.at++
		case strings.IndexByte(";\n&|()<>", c) >= 0:
			return
		default:
			w := r.word()
			if !w.quoted && w.text == "do" {
				return
			}
			n.args = append(n.args, w)
			if n.args[0].text == "case" && len(n.args) > 2 && w.text == "in" {
				return
			}
		}
	}
}

func (r *shellReader) redirect(n *shellNode, number string, both bool) {
	sign := ""
	for r.at < len(r.text) && len(sign) < 3 && strings.IndexByte("<>&|", r.text[r.at]) >= 0 {
		c := r.text[r.at]
		if c == '|' && sign != ">" || c == '&' && sign != "<" && sign != ">" {
			break
		}
		r.at++
		if sign += string(c); c == '&' {
			break
		}
	}
	if sign == "<<" && r.at < len(r.text) && r.text[r.at] == '-' {
		r.at++
	}
	for r.at < len(r.text) && (r.text[r.at] == ' ' || r.text[r.at] == '\t') {
		r.at++
	}
	if sign == "" || r.at >= len(r.text) {
		return
	}
	target := r.word()
	if sign == "<<" {
		if strings.Contains(r.text[r.at:min(len(r.text), r.at+4096)], "\n") {
			r.here = append(r.here, hereText{n, len(n.redirects), target.text, target.quoted})
		}
		sign = "<<<"
	}
	if sign == ">&" && !descriptor.MatchString(target.text) && !strings.HasPrefix(target.text, "$") && target.text != "-" {
		sign, both = ">", true
	}
	n.redirects = append(n.redirects, redirect{number: number, sign: sign, both: both, target: target})
}

// hereTexts reads the texts that the last line asked for.
func (r *shellReader) hereTexts() {
	for _, h := range r.here {
		start, end := r.at, len(r.text)
		for r.at < len(r.text) {
			line, _, _ := strings.Cut(r.text[r.at:], "\n")
			at := r.at
			if r.at = min(r.at+len(line)+1, len(r.text)); strings.TrimSpace(line) == h.end {
				end = at
				break
			}
		}
		w := shellWord{text: r.text[start:end], quoted: true}
		if h.raw {
			w.raw = true
		} else {
			w.scripts = innerScripts(w.text)
		}
		h.node.redirects[h.at].target = w
	}
	r.here = nil
}

// word reads one word. A quote without its partner is a letter, because
// command lines of the system have lost some of their quotes.
func (r *shellReader) word() (w shellWord) {
	var text strings.Builder
	start := r.at
	for r.at < len(r.text) {
		c := r.text[r.at]
		switch {
		case c == '\\' && r.at+1 < len(r.text):
			text.WriteByte(r.text[r.at+1])
			r.at += 2
			continue
		case c == '$' && r.at+1 < len(r.text) && r.text[r.at+1] == '\'':
			if end := escapedQuote(r.text, r.at+2); end >= 0 {
				text.WriteString(plainEscapes(r.text[r.at+2 : end]))
				w.quoted = true
				r.at = end + 1
				continue
			}
		case c == '$' && r.at+1 < len(r.text) && r.text[r.at+1] == '"':
			r.at++
			continue
		case c == '$' && r.at+1 < len(r.text) && r.text[r.at+1] == '[':
			if end := strings.IndexByte(r.text[r.at:], ']'); end > 0 { // $[ a + 1 ] is a number
				w.scripts = append(w.scripts, innerScripts(r.text[r.at+2:r.at+end])...)
				text.WriteByte('0')
				r.at += end + 1
				continue
			}
		case c == '(' && r.at > start && arrayName.MatchString(text.String()): // a=( one two )
			end := closingParen(r.text, r.at+1)
			part := r.text[r.at+1 : end]
			if end == len(r.text) { // without an end it may be anything
				w.scripts = append(w.scripts, part)
			} else {
				w.scripts = append(w.scripts, innerScripts(part)...)
			}
			text.WriteString("(" + part + ")")
			r.at = min(end+1, len(r.text))
			continue
		case c == '\'':
			if end := strings.IndexByte(r.text[r.at+1:], '\''); end >= 0 {
				text.WriteString(r.text[r.at+1 : r.at+1+end])
				w.quoted = true
				r.at += end + 2
				continue
			}
		case c == '"':
			if end := closingQuote(r.text, r.at+1); end >= 0 {
				part := r.text[r.at+1 : end]
				w.scripts = append(w.scripts, innerScripts(part)...)
				text.WriteString(unescape.Replace(part))
				w.quoted = true
				r.at = end + 1
				continue
			}
		case c == '$' && r.at+1 < len(r.text) && r.text[r.at+1] == '(', (c == '<' || c == '>') && r.at == start && r.at+1 < len(r.text) && r.text[r.at+1] == '(':
			end := closingParen(r.text, r.at+2)
			if part := r.text[r.at+2 : end]; c == '$' && isNumber(part) { // $(( a + 1 ))
				w.scripts = append(w.scripts, innerScripts(part)...)
				text.WriteByte('0')
				r.at = min(end+1, len(r.text))
				continue
			}
			w.scripts = append(w.scripts, r.text[r.at+2:end])
			text.WriteString(r.text[r.at:min(end+1, len(r.text))])
			r.at = min(end+1, len(r.text))
			continue
		case c == '$' && r.at+1 < len(r.text) && r.text[r.at+1] == '{':
			if end := strings.IndexByte(r.text[r.at:], '}'); end > 0 {
				text.WriteString(r.text[r.at : r.at+end+1])
				r.at += end + 1
				continue
			}
		case c == '`':
			if end := strings.IndexByte(r.text[r.at+1:], '`'); end >= 0 {
				w.scripts = append(w.scripts, r.text[r.at+1:r.at+1+end])
				text.WriteString(r.text[r.at : r.at+end+2])
				r.at += end + 2
				continue
			}
		case strings.IndexByte(" \t\r\n;&|()<>", c) >= 0:
			if r.at == start { // nothing here to read
				r.at++
			}
			w.text = text.String()
			return w
		}
		text.WriteByte(c)
		r.at++
	}
	w.text = text.String()
	return w
}

var unescape = strings.NewReplacer(`\"`, `"`, `\$`, `$`, `\\`, `\`, "\\`", "`")

// isNumber reports the inner part of $(( )).
func isNumber(part string) bool {
	return strings.HasPrefix(part, "(") && closingParen(part, 1) == len(part)-1 && !notNumbers.MatchString(part)
}

// escapedQuote finds the end of $'...', where \' is a letter.
func escapedQuote(text string, at int) int {
	for ; at < len(text); at++ {
		switch text[at] {
		case '\\':
			at++
		case '\'':
			return at
		}
	}
	return -1
}

var shellEscape = regexp.MustCompile(`\\(x[0-9A-Fa-f]{1,2}|[0-7]{1,3}|.)`)

func plainEscapes(text string) string {
	return shellEscape.ReplaceAllStringFunc(text, func(s string) string {
		switch s[1] {
		case 'n':
			return "\n"
		case 't', 'r':
			return " "
		case 'x':
			if v, err := strconv.ParseUint(s[2:], 16, 8); err == nil {
				return string([]byte{byte(v)})
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			if v, err := strconv.ParseUint(s[1:], 8, 8); err == nil {
				return string([]byte{byte(v)})
			}
		}
		return s[1:]
	})
}

func closingQuote(text string, at int) int {
	for ; at < len(text); at++ {
		switch text[at] {
		case '\\':
			at++
		case '$':
			if at+1 < len(text) && text[at+1] == '(' { // it may hold quotes of its own
				if end := closingParen(text, at+2); end < len(text) {
					at = end
				}
			}
		case '"':
			return at
		}
	}
	return -1
}

// closingParen returns the end of the text when the bracket stays open.
func closingParen(text string, at int) int {
	open := 1
	for ; at < len(text); at++ {
		switch text[at] {
		case '\\':
			at++
		case '\'':
			if at > 0 && text[at-1] == '$' {
				if end := escapedQuote(text, at+1); end >= 0 {
					at = end
				}
			} else if end := strings.IndexByte(text[at+1:], '\''); end >= 0 {
				at += end + 1
			}
		case '#':
			if at > 0 && strings.IndexByte(" \t\n;", text[at-1]) >= 0 {
				if end := strings.IndexByte(text[at:], '\n'); end >= 0 {
					at += end
				}
			}
		case '(':
			open++
		case ')':
			if open--; open == 0 {
				return at
			}
		}
	}
	return len(text)
}

// innerScripts finds the $(...) and `...` inside double quotes.
func innerScripts(text string) (scripts []string) {
	for at := 0; at < len(text); at++ {
		switch text[at] {
		case '\\':
			at++
		case '$':
			if at+1 < len(text) && text[at+1] == '(' {
				end := closingParen(text, at+2)
				scripts = append(scripts, text[at+2:end])
				at = end
			}
		case '`':
			if end := strings.IndexByte(text[at+1:], '`'); end >= 0 {
				scripts = append(scripts, text[at+1:at+1+end])
				at += end + 1
			}
		}
	}
	return scripts
}
