package runtime

import (
	"path"
	"regexp"
	"slices"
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
	shellDevice     = regexp.MustCompile(`/dev/(tcp|udp)\b`)
	networkProgram  = regexp.MustCompile(`\b(nc|ncat|netcat|telnet|socat|s_client|ztcp)\b`)
	plainText       = strings.NewReplacer(`"`, "", `'`, "", `\`, "")
	nearDevice      = regexp.MustCompile(`^/dev/(tcp|udp)/(localhost|127\.[\d.]+|0\.0\.0\.0|\[?::1\]?)/`)
	classicShell    = regexp.MustCompile(`(?:^|[\s;&|"'(=\x60])(?:\S*/)?(?:busybox\s+)?(?:ba|z|k|da|a|mk)?sh\s+(?:-\S+\s+)*-\w*i\b`)
	inputFromOutput = regexp.MustCompile(`(?:^|\D)0\s*[<>]&\s*1\b`)
	shellCall       = regexp.MustCompile(`^\s*(?:\S*/)?(?:ba|z|k|da|a|mk)?sh\s+(?:-\S+\s+)*-\w*c\s+`)
	variable        = regexp.MustCompile(`\$\{?[!#]?(\w+|[@*])`)
	assignment      = regexp.MustCompile(`^([A-Za-z_]\w*)\+?=`)
	descriptor      = regexp.MustCompile(`^(?:/dev/fd/|/proc/(?:self|\$\$)/fd/)?(\d{1,3})-?$`)
	codeThatRuns    = regexp.MustCompile(`(?i)\b(exec\w*|eval|system|popen|subprocess|spawn\w*|compile|pickle|marshal|runpy|qx|loadstring|dofile)\b|\x60`)
	secretFile      = regexp.MustCompile(`/etc/(shadow|gshadow|sudoers)|\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.(aws|kube|gnupg|docker)/|\.(pem|key|kdbx|netrc|pgpass)\b`)

	// A socket whose text is run as a command.
	socketCommands = regexp.MustCompile(`(?i)\b(recv|makefile)\(.*\b(exec|eval|popen|subprocess\.\w+|system|check_output|call|run)\s*\(\s*\[?\s*[^"'\[\]\s)]|` +
		`\b(exec|eval|popen|system|check_output|call|run)\s*\(\s*\[?\s*[^"'\[\]\s)].*\b(recv|makefile)\(`)

	shellPrograms = words("sh bash zsh ksh dash ash mksh fish csh tcsh rbash")
	interpreters  = words("python perl ruby node nodejs php lua tclsh")
	// They look at an answer, or make and send a text.
	readsAnswer = words(": true false echo printf cat tac head tail grep egrep fgrep rg sed awk gawk mawk cut tr wc read mapfile readarray test [ [[ sleep jq yq sort uniq tee dd xxd od hexdump strings column fold iconv base64 base32 openssl gzip gunzip zcat cmp diff md5sum sha1sum sha256sum logger date expr let wait kill exit return break continue set unset")
	sendsText   = words(": true false echo printf cat head tail grep egrep fgrep sed awk gawk mawk cut tr wc test [ [[ sleep jq sort uniq tee dd xxd base64 base32 openssl gzip bzip2 xz zstd zip tar date logger uptime hostname expr kill exit return break continue set unset")
	sendsFiles  = words("cat head tail tee dd xxd base64 base32 openssl gzip bzip2 xz zstd zip tar sort sed")
)

func words(s string) []string { return strings.Fields(s) }

// shellThroughSocket reports a one-line program that hands a shell to a socket.
func shellThroughSocket(line string) bool {
	return inlineSocket.MatchString(line) && (shellHandover.MatchString(line) || socketCommands.MatchString(line))
}

// networkFlow says what a command line does with its connections.
func networkFlow(line string) netUse {
	device := shellDevice.MatchString(line) || strings.Contains(line, "/dev/") && shellDevice.MatchString(plainText.Replace(line))
	if !device && !networkProgram.MatchString(line) {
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
	f := &netFlow{fds: map[string]carries{}, pipes: map[string]bool{}, files: map[string]bool{}, from: map[string]bool{}, values: map[string]string{}, budget: 40*len(line) + 4096}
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
	values map[string]string  // variables with a known text
	budget int                // stops a line that is made to take long
}

func (f *netFlow) found(use netUse) { f.worst = max(f.worst, use) }

// script follows a text that a shell runs, and says whether its output comes
// from a connection.
func (f *netFlow) script(text string, in, out carries, depth int) carries {
	if f.budget -= len(text); f.budget < 0 || depth > 8 {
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
	for _, line := range lines {
		f.fds["0"], f.fds["1"] = f.fds["0"]|in, f.fds["1"]|out
		in, out = f.fds["0"], f.fds["1"]   // exec may have changed them
		ends := make([]carries, len(line)) // where the output of each goes in the end
		ends[len(line)-1] = out
		for i := len(line) - 1; i > 0; i-- {
			if ends[i-1] = f.sink(line[i]); ends[i-1] == 0 {
				ends[i-1] = ends[i]
			}
		}
		from := in
		for i, node := range line {
			from = f.node(node, from, ends[i], i > 0, depth)
		}
		result |= from
		in, out = f.fds["0"], f.fds["1"]
	}
	return result
}

// sink says which connection gets what a command of a pipe reads.
func (f *netFlow) sink(n *shellNode) carries {
	_, args := n.program()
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
	case f.files[cleanName(name)]:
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
	if len(f.values) == 0 || !strings.Contains(text, "$") || len(text) > 4096 {
		return text
	}
	return variable.ReplaceAllStringFunc(text, func(m string) string {
		if v, ok := f.values[strings.TrimLeft(m, "${")]; ok {
			return v
		}
		return m
	})
}

// carried says whether a word holds text from a connection.
func (f *netFlow) carried(w shellWord, in carries, depth int) (result carries) {
	for _, s := range w.scripts {
		if inner, ok := strings.CutPrefix(strings.TrimSpace(s), "<"); ok && !strings.HasPrefix(inner, "(") && !strings.ContainsAny(inner, ";|&\n") {
			result |= f.opened(&shellNode{redirects: []redirect{{number: "0", sign: "<", target: shellWord{text: strings.Trim(strings.TrimSpace(inner), `"'`)}}}}, 0, 0, 0)["0"] // $(<file)
			if strings.HasPrefix(strings.TrimSpace(inner), "&") {
				result |= f.fds[strings.Trim(inner, "& ")]
			}
		}
		result |= f.script(s, in, 0, depth)
	}
	if len(f.from) > 0 {
		for _, m := range variable.FindAllStringSubmatch(w.text, 50) {
			if f.from[m[1]] {
				result |= network
			}
		}
	}
	return result
}

// node follows one command of a pipe and says whether its output comes from a
// connection.
func (f *netFlow) node(n *shellNode, in, out carries, fromPipe bool, depth int) carries {
	fds := f.opened(n, in, out, depth+1)
	in, out = fds["0"], fds["1"]
	if n.inside != nil {
		saved := f.fds
		f.fds = fds
		result := f.list(n.inside, in, out, depth+1)
		f.fds = saved
		if in != 0 && result == 0 {
			result = in
		}
		f.written(n, result)
		return result
	}

	set, args := n.program()
	for _, w := range set {
		name := assignment.FindStringSubmatch(w.text)[1]
		what := f.carried(w, in, depth)
		if f.from[name] = what != 0; what == 0 && len(w.text) < 300 {
			f.values[name] = f.known(w.text[strings.Index(w.text, "=")+1:])
		}
	}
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
	for i, w := range rest {
		texts[i] = f.known(w.text)
		given |= f.carried(w, in, depth)
		// A script inside quotes, for any program that may run or keep it.
		if w.quoted && !slices.Contains([]string{"grep", "egrep", "fgrep", "rg", "ag"}, name) && !slices.Contains(shellPrograms, name) &&
			(strings.Contains(w.text, "/dev/tcp/") || strings.Contains(w.text, "/dev/udp/")) {
			f.script(w.text, in, 0, depth)
		}
	}
	if f.carried(args[0], in, depth) != 0 || f.files[cleanName(f.known(args[0].text))] {
		f.found(netCommands)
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
	case name == "read" || name == "mapfile" || name == "readarray":
		f.reads(name, texts, fds)
		return 0
	case name == "set":
		for _, v := range []string{"@", "*", "1", "2", "3"} {
			f.from[v] = given != 0
		}
	case name == "for" || name == "select":
		if len(rest) > 0 {
			f.from[rest[0].text] = given != 0
		}
		return 0
	case name == "export" || name == "local" || name == "declare" || name == "readonly" || name == "typeset":
		for _, w := range rest {
			if m := assignment.FindStringSubmatch(w.text); m != nil {
				f.from[m[1]] = f.carried(w, in, depth) != 0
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
		return 0
	case name == "parallel" && len(rest) == 0 && in != 0:
		f.found(netCommands)
	case name == "xargs" || name == "parallel":
		f.each(rest, in)
	case name == "chmod":
		for _, t := range texts[min(1, len(texts)):] {
			if f.files[cleanName(t)] && makesProgram.MatchString(strings.Join(texts, " ")) {
				f.found(netCommands)
			}
		}
	case name == "cp" || name == "mv" || name == "install" || name == "ln":
		for _, t := range texts {
			if f.files[cleanName(t)] {
				f.files[cleanName(texts[len(texts)-1])] = true
			}
		}
	case name == "awk" || name == "gawk" || name == "mawk":
		if in != 0 && awkRuns.MatchString(strings.Join(texts, " ")) {
			f.found(netCommands)
		}
	case name == "sed":
		if in != 0 && sedRuns.MatchString(strings.Join(texts, " ")) {
			f.found(netCommands)
		}
	case isNetworkProgram(args):
		f.written(n, network)
		return network
	}

	sends := out
	for _, t := range texts {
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
				f.files[cleanName(target)] = true
			}
		default:
			result |= f.target(t) & network
		}
	}
	f.written(n, result)

	connected := n.connects(f) || fromPipe
	if in&away != 0 && connected && !slices.Contains(readsAnswer, name) && !harmlessCode(name, texts) {
		f.found(netProgram)
	}
	if sends&away != 0 {
		switch {
		case !slices.Contains(sendsText, name):
			f.found(netProgram)
		case slices.Contains(sendsFiles, name) && hasFile(n, name, texts):
			if f.found(netFile); secretFile.MatchString(strings.Join(texts, " ") + n.inputs()) {
				f.found(netSecret)
			}
		}
	}
	return result
}

var (
	makesProgram = regexp.MustCompile(`(^|\s)(\S*[+=][rwst]*x|\d*[1357]\d{0,2})\s`)
	awkRuns      = regexp.MustCompile(`\bsystem\s*\(|\|\s*(getline|&|"|sh\b)|"\s*(ba)?sh\s*"`)
	sedRuns      = regexp.MustCompile(`(^|[\s"';\d])e(["'\s;]|$)|(^|[\s"';])s([^\w\s]).*[^\w\s]\w*e\w*(["'\s;]|$)`)
)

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
				if f.carried(code, in, depth) != 0 || f.files[cleanName(f.known(code.text))] {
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
				if in|given != 0 && codeThatRuns.MatchString(code) || given != 0 {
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
	var names []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case strings.HasPrefix(a, "-u") && len(a) > 2:
			in = fds[a[2:]]
		case a == "-u" && i+1 < len(args):
			i++
			if in = fds[args[i]]; strings.HasPrefix(args[i], "$") {
				for _, v := range fds {
					in |= v
				}
			}
		case len(a) == 2 && a[0] == '-' && (strings.Contains("dnNpi", a[1:]) || a == "-t" && name == "read" || strings.Contains("OcC", a[1:])):
			i++
		case !strings.HasPrefix(a, "-"):
			names = append(names, a)
		}
	}
	if names == nil {
		names = []string{"REPLY", "MAPFILE"}
	}
	for _, name := range names {
		f.from[name] = in != 0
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

// written notes the files that get text from a connection.
func (f *netFlow) written(n *shellNode, what carries) {
	for _, r := range n.redirects {
		text := f.known(r.target.text)
		if r.sign[0] == '>' && (r.number == "1" || r.both) && !strings.HasPrefix(text, "/dev/") && !descriptor.MatchString(text) {
			if what != 0 {
				f.files[cleanName(text)] = true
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
	return isNetworkName(name) || name == "openssl" && len(args) > 1 && args[1].text == "s_client"
}

func cleanName(name string) string {
	if name == "" {
		return name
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

func (n *shellNode) inputs() string {
	text := ""
	for _, r := range n.redirects {
		if r.sign == "<" {
			text += " " + r.target.text
		}
	}
	return text
}

// program takes off what stands before the name of the program.
func (n *shellNode) program() (set, args []shellWord) {
	args = n.args
	for len(args) > 0 && assignment.MatchString(args[0].text) && !strings.HasPrefix(args[0].text, "=") {
		set, args = append(set, args[0]), args[1:]
	}
	if len(args) > 0 {
		set = nil // they hold for this command only
	}
	for len(args) > 0 {
		withValue := ""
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
		case "nohup", "setsid", "command", "builtin", "busybox", "time", "coproc", "unbuffer", "!", "if", "then", "else", "elif", "do", "while", "until":
		default:
			return set, args
		}
		name := path.Base(args[0].text)
		args = args[1:]
		for len(args) > 0 {
			text := args[0].text
			switch {
			case strings.HasPrefix(text, "-") && len(text) > 1:
				if len(text) == 2 && strings.Contains(withValue, text[1:]) && len(args) > 1 {
					args = args[1:]
				}
			case name == "env" && assignment.MatchString(text), name == "sudo" && assignment.MatchString(text):
			case name == "timeout" && strings.Trim(text, "0123456789.smhd") == "":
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
	}
	return set, args
}

// What follows reads the writing of a shell as far as it matters here. What is
// not clear counts as a command, because nothing may get lost.

type shellWord struct {
	text    string   // without quotes
	quoted  bool     // at least a part was in quotes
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
	exec      bool
}

type shellReader struct {
	text string
	at   int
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
		case c == '\n' || c == ';':
			r.at++
			endLine()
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
			r.at++
			if depth > 30 {
				break
			}
			if len(node.args) == 0 {
				endNode()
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
	for r.at < len(r.text) && (r.text[r.at] == ' ' || r.text[r.at] == '\t') {
		r.at++
	}
	if sign == "" || r.at >= len(r.text) {
		return
	}
	target := r.word()
	if sign == ">&" && !descriptor.MatchString(target.text) && !strings.HasPrefix(target.text, "$") && target.text != "-" {
		sign, both = ">", true
	}
	n.redirects = append(n.redirects, redirect{number: number, sign: sign, both: both, target: target})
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
			if end := strings.IndexByte(text[at+1:], '\''); end >= 0 {
				at += end + 1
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
