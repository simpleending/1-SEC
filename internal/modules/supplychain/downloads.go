package supplychain

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	downloader = regexp.MustCompile(`\b(curl|wget)(\.exe)?\s`)
	// The text that a download prints is run at once.
	runsOutput = regexp.MustCompile("\\b((ba|da|z|k)?sh(\\s+-\\w+)*|eval|source|exec|python[\\d.]*\\s+-c|perl\\s+-e|ruby\\s+-e|node\\s+-e)\\s+(<<<\\s*)?[\"']?(\\$\\(|<\\(|\\x60)\\s*(sudo\\s+)?(curl|wget)\\s|" +
		"\\b(python[\\d.]*|perl|ruby|node|php)\\s+<<<\\s*[\"']?(\\$\\(|\\x60)\\s*(sudo\\s+)?(curl|wget)\\s|(^|[;&|\\s])\\.\\s+<\\(\\s*(curl|wget)\\s")
	// The same in two steps: the text is kept under a name, and the name is run.
	keepsOutput = regexp.MustCompile("\\b(\\w+)=[\"']?(?:\\$\\(|\\x60)\\s*(?:sudo\\s+)?(?:curl|wget)\\s")
	runsKept    = regexp.MustCompile(`(?:\beval|\b(?:ba|da|z|k)?sh\s+(?:-\w+\s+)*-\w*c|\bpython[\d.]*\s+-c|\b(?:perl|ruby|node)\s+-e|\b(?:(?:ba|da|z|k)?sh|python[\d.]*|perl|ruby|node|php)\s+(?:-\w*\s+)*<<<)\s*["']?\$\{?(\w+)\}?["']?(?:$|[\s;&|)])|` +
		`\b(?:echo|printf)\b[^\n|;&]*\$\{?(\w+)\}?["']?\s*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:ba|da|z|k)?sh\b`)

	lastPart = regexp.MustCompile(`^(?:(?:https?|ftp)://)?[^\s"'?#;|&/]+/(?:[^\s"'?#;|&]*/)?([^\s"'?#;|&/]+)`)
	// A key of the build server as part of an address or of the text it sends.
	// Signing in to an API with it is ordinary, whoever runs that API.
	buildKey     = regexp.MustCompile(`\$\{?\{?\s*(secrets\.|env\.)?(GITHUB|GH|NPM|NODE_AUTH|PYPI|TWINE|CARGO|DOCKER|AWS|AZURE|GOOGLE|SSH)\w*(TOKEN|SECRET|KEY|PASS|PASSWORD|PASSPHRASE)\b`)
	signInHeader = regexp.MustCompile(`(?i)^\s*[\w-]*(auth|token|api-?key|access-?key|jfrog-art-api)[\w-]*\s*:`)
	signInPart   = regexp.MustCompile(`^(\w+://)?[^/@\s]*@`)
	secretFile   = regexp.MustCompile(`\.npmrc\b|\.netrc\b|\.pypirc\b|\.git-credentials\b|\.ssh(/|["')\s]|$)|\.aws(/|["')\s]|$)|\.kube(/|["')\s]|$)|\.docker/config|\bid_(rsa|ed25519|ecdsa)\b|/etc/(passwd|shadow)\b`)
	openFile     = regexp.MustCompile(`[^\s"'(]*(\.pub|\.ssh/(known_hosts|config))\b`)
	readsInside  = regexp.MustCompile("\\$\\(|<\\(|\\x60")
	rawServer    = regexp.MustCompile(`(?i)\b(?:https?|ftp)://(?:[^\s/@"']*@)?(\[[0-9a-f:.]+\]|[0-9a-fx.]+)(?:[:/?\s"']|$)`)
)

// runsDownload looks at what a build step does with curl and wget: nearly every
// one fetches a tool or a file, and few run what came without looking at it,
// ask a server that has no name or send a key away.
func runsDownload(content string) bool {
	if !strings.Contains(content, "curl") && !strings.Contains(content, "wget") {
		return false
	}
	content = strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\\\n", "  ")
	if runsOutput.MatchString(content) || runsKeptDownload(content) {
		return true
	}
	// Only the surroundings of a download are read. The two limits keep a log that
	// is full of downloads from taking long.
	const near = 4000
	budget, fileBudget := 2<<20, 1<<20
	for _, at := range downloader.FindAllStringIndex(content, -1) {
		before := content[max(0, at[0]-near):at[0]]
		if end := strings.LastIndexByte(before, '\n'); end >= 0 {
			before = before[end+1:]
		}
		text := content[at[0]:min(len(content), at[0]+near)]
		stages, end := pipeline(text, openContext(before))
		if budget -= len(before) + end; budget < 0 {
			break
		}
		for _, words := range stages[1:] {
			if runsItsInput(words) {
				return true
			}
		}
		r := readRequest(stages[0])
		if r.sendsKey || r.sendsInput && pipedKey(before) || namelessServer(text[:end]) {
			return true
		}
		for _, file := range r.savedAs() {
			if !strings.Contains(text[end:], strings.TrimPrefix(file, "./")) {
				continue
			}
			if fileBudget -= len(text) - end; fileBudget >= 0 && runsFile(text[end:], file) {
				return true
			}
		}
	}
	return false
}

func runsKeptDownload(content string) bool {
	kept := map[string]int{}
	for _, m := range keepsOutput.FindAllStringSubmatchIndex(content, -1) {
		if name := content[m[2]:m[3]]; kept[name] == 0 {
			kept[name] = m[3]
		}
	}
	if len(kept) == 0 {
		return false
	}
	for _, m := range runsKept.FindAllStringSubmatchIndex(content, -1) {
		for _, g := range []int{2, 4} {
			if m[g] < 0 {
				continue
			}
			if at := kept[content[m[g]:m[g+1]]]; at > 0 && at < m[g] {
				return true
			}
		}
	}
	return false
}

// pipedKey says that the command in front of a pipe reads a key.
func pipedKey(before string) bool {
	if end := max(strings.LastIndexByte(before, ';'), strings.LastIndex(before, "&&"), strings.LastIndex(before, "||")); end >= 0 {
		before = before[end:]
	}
	return strings.Contains(before, "|") && (buildKey.MatchString(before) || namesSecretFile(before))
}

func namesSecretFile(text string) bool {
	return secretFile.MatchString(openFile.ReplaceAllString(text, " "))
}

// request is what one curl or wget command sends and saves.
type request struct {
	sendsKey, sendsInput bool
	out, dir             string
	addresses            []string
	named                bool // the file keeps the name it has on the server
}

// Options of one letter that take a value, and those among them that stay on
// this computer or sign in. Everything else can carry a key to a stranger.
var shortOptions = map[string]struct{ valued, quiet string }{
	"curl": {"AbcCdDeEFHKmoPQrtTuUwxXyYz", "cCDEKmoPrtuUwyYz"},
	"wget": {"aABDeiIloOPQRtTUwX", "aADiIloOPQRtTwX"},
}

// quietOptions take a value that stays here or signs in.
var quietOptions = map[string]bool{
	"--user": true, "--proxy-user": true, "--oauth2-bearer": true, "--pass": true, "--proxy-pass": true, "--aws-sigv4": true, "--tlspassword": true, "--tlsuser": true,
	"--password": true, "--http-user": true, "--http-password": true, "--proxy-password": true, "--ftp-user": true, "--ftp-password": true,
	"--output": true, "--output-dir": true, "--output-document": true, "--directory-prefix": true, "--output-file": true, "--append-output": true,
	"--cert": true, "--key": true, "--cacert": true, "--capath": true, "--proxy-cert": true, "--proxy-key": true, "--proxy-cacert": true, "--pubkey": true,
	"--certificate": true, "--private-key": true, "--ca-certificate": true, "--ca-directory": true, "--netrc-file": true, "--config": true,
	"--cookie-jar": true, "--dump-header": true, "--stderr": true, "--trace": true, "--trace-ascii": true, "--write-out": true, "--unix-socket": true,
}

func readRequest(words []string) request {
	var r request
	if len(words) == 0 {
		return r
	}
	wget := strings.HasPrefix(words[0], "wget")
	short := shortOptions["curl"]
	if wget {
		short = shortOptions["wget"]
	}
	r.named = wget
	words = words[1:]
	next := func() string {
		if len(words) == 0 {
			return ""
		}
		w := words[0]
		words = words[1:]
		return w
	}
	for len(words) > 0 {
		w := next()
		switch {
		case w == "<" || w == "<<<":
			if text := next(); buildKey.MatchString(text) && w == "<<<" || namesSecretFile(text) {
				r.sendsKey = true
			}
		case strings.Trim(w, "<>&") == "":
			if file := next(); !strings.HasPrefix(w, "<") && !strings.HasSuffix(w, "&") {
				r.out = file
			}
		case strings.HasPrefix(w, "--"):
			name, value, given := strings.Cut(w, "=")
			if !given && (quietOptions[name] || longData(name) || name == "--header" || name == "--proxy-header") {
				value = next()
			}
			r.option(name, value)
		case len(w) > 1 && w[0] == '-':
			for i := 1; i < len(w); i++ {
				if w[i] == 'O' && !wget {
					r.named = true
				}
				if strings.IndexByte(short.valued, w[i]) < 0 {
					continue
				}
				value := strings.TrimPrefix(w[i+1:], "=")
				if value == "" {
					value = next()
				}
				r.letter(w[i], value, wget, strings.IndexByte(short.quiet, w[i]) >= 0)
				break
			}
		default:
			r.address(w)
		}
	}
	return r
}

func longData(name string) bool {
	switch name {
	case "--json", "--upload-file", "--post-file", "--body-file", "--post-data", "--body-data", "--url-query", "--form", "--form-string":
		return true
	}
	return strings.HasPrefix(name, "--data")
}

func (r *request) option(name, value string) {
	switch {
	case name == "--header" || name == "--proxy-header":
		r.header(value)
	case name == "--upload-file" || name == "--post-file" || name == "--body-file":
		r.file(value)
	case longData(name):
		r.data(value)
	case name == "--remote-name" || name == "--remote-name-all":
		r.named = true
	case name == "--output" || name == "--output-document":
		r.out = value
	case name == "--output-dir" || name == "--directory-prefix":
		r.dir = value
	case name == "--url":
		if value != "" {
			r.address(value)
		}
	case !quietOptions[name]:
		r.sendsKey = r.sendsKey || buildKey.MatchString(value)
	}
}

func (r *request) letter(c byte, value string, wget, quiet bool) {
	switch {
	case c == 'O' && wget || c == 'o' && !wget:
		r.out = value
	case c == 'P' && wget:
		r.dir = value
	case c == 'H':
		r.header(value)
	case c == 'T' && !wget:
		r.file(value)
	case c == 'd' || c == 'F':
		r.data(value)
	case !quiet:
		r.sendsKey = r.sendsKey || buildKey.MatchString(value) || readsInside.MatchString(value) && namesSecretFile(value)
	}
}

func (r *request) header(value string) {
	if !signInHeader.MatchString(value) {
		r.data(value)
	}
}

func (r *request) data(value string) {
	from := strings.IndexAny(value, "@<")
	if buildKey.MatchString(value) || (from >= 0 || readsInside.MatchString(value)) && namesSecretFile(value) {
		r.sendsKey = true
	}
	if from >= 0 && (value[from+1:] == "-" || value[from+1:] == "/dev/stdin") {
		r.sendsInput = true
	}
}

func (r *request) file(value string) {
	r.sendsKey = r.sendsKey || buildKey.MatchString(value) || namesSecretFile(value)
	r.sendsInput = r.sendsInput || value == "-" || value == "." || value == "/dev/stdin"
}

func (r *request) address(value string) {
	r.addresses = append(r.addresses, value)
	value = signInPart.ReplaceAllString(value, "$1")
	if buildKey.MatchString(value) || readsInside.MatchString(value) && namesSecretFile(value) {
		r.sendsKey = true
	}
}

// savedAs lists the names under which the download can be started.
func (r *request) savedAs() (files []string) {
	switch {
	case r.out == "-" || strings.HasPrefix(r.out, "/dev/") && !strings.HasPrefix(r.out, "/dev/shm/"):
		return nil
	case r.out != "":
		files = append(files, r.out)
	case r.named:
		for _, a := range r.addresses {
			if m := lastPart.FindStringSubmatch(a); m != nil {
				files = append(files, m[1])
			}
		}
	}
	if r.dir != "" {
		for _, f := range files {
			files = append(files, strings.TrimSuffix(r.dir, "/")+"/"+f)
		}
	}
	return files
}

// Programs that start another one, and their options that take a value.
var starters = map[string][]string{
	"sudo": {"-u", "-g", "-h", "-p", "-C", "-T", "-D", "-R", "-U", "--user", "--group", "--host", "--prompt", "--chdir"}, "doas": {"-u", "-C"},
	"env": {"-u", "-C", "--unset", "--chdir"}, "nice": {"-n"}, "timeout": {"-k", "-s"}, "stdbuf": {"-i", "-o", "-e"},
	"busybox": nil, "nohup": nil, "exec": nil, "command": nil, "time": nil, "setsid": nil,
}

var (
	assignment  = regexp.MustCompile(`^\w+=`)
	shellName   = regexp.MustCompile(`^(ba|da|a|z|k|fi)?sh(\.exe)?$`)
	interpreter = regexp.MustCompile(`^(python|perl|ruby|node|php|pwsh|powershell)[\d.]*(\.exe)?$`)
	// Letters of options that name the code to run, so that the input is data.
	givenCode = map[string]string{"python": "cmhV", "perl": "eEnpiv", "ruby": "enpv", "node": "epcvh", "php": "rfviRBF"}
)

// runsItsInput says that a command behind a pipe runs the text that comes in.
func runsItsInput(words []string) bool {
	for len(words) > 0 {
		name := path.Base(words[0])
		valued, starts := starters[name]
		if !starts && !assignment.MatchString(words[0]) {
			break
		}
		words = words[1:]
		for starts && len(words) > 0 && strings.HasPrefix(words[0], "-") {
			option := words[0]
			words = words[1:]
			if len(words) == 0 {
				break
			}
			if name == "env" && option == "-S" {
				words = append(strings.Fields(words[0]), words[1:]...)
			} else if slices.Contains(valued, option) {
				words = words[1:]
			}
		}
		if name == "timeout" && len(words) > 0 {
			words = words[1:]
		}
	}
	if len(words) == 0 {
		return false
	}
	name := path.Base(words[0])
	if shellName.MatchString(name) {
		return true
	}
	m := interpreter.FindStringSubmatch(name)
	if m == nil {
		return false
	}
	args := words[1:]
	if m[1] == "pwsh" || m[1] == "powershell" {
		return len(args) == 0 || slices.Contains(args, "-") || !slices.ContainsFunc(args, func(a string) bool {
			a = strings.ToLower(a)
			return !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "-f") || strings.HasPrefix(a, "-e")
		})
	}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-" || a == "/dev/stdin":
			return true
		case strings.Trim(a, "<>&") == "":
			return !strings.HasPrefix(a, "<") // the input comes from elsewhere
		case !strings.HasPrefix(a, "-"):
			return false
		case strings.HasPrefix(a, "--"):
			if a == "--eval" || a == "--print" || a == "--check" || a == "--version" || a == "--help" {
				return false
			}
		case strings.ContainsAny(a[1:], givenCode[m[1]]):
			return false
		case m[1] == "python" && (a == "-X" || a == "-W"):
			i++
		}
	}
	return true
}

// runsFile reports a shell or another interpreter that is given the file. A
// script, and a program in an open folder, can also be started by its name;
// other tools that a build fetches are started like that all the time.
func runsFile(text, file string) bool {
	name := regexp.QuoteMeta(strings.TrimPrefix(file, "./"))
	starts := `(^|[;&|\s])((ba|da|z|k)?sh|python[\d.]*|perl|ruby|node|php|source|\.)\s+(-\w+\s+)*["']?(\./)?` + name
	if strings.HasSuffix(file, ".sh") || strings.HasPrefix(file, "/tmp/") || strings.HasPrefix(file, "/var/tmp/") || strings.HasPrefix(file, "/dev/shm/") {
		starts += `|(^|[;&|\n]|\b(sudo|then|do|nohup|exec|env)\s)\s*(run:\s*)?["']?(\./)?` + name
	}
	rx, err := regexp.Compile(`(` + starts + `)(["';&|\s]|$)`)
	return err == nil && rx.MatchString(text)
}

// namelessServer reports a download from a bare address in the internet, also
// written as one number.
func namelessServer(command string) bool {
	for _, m := range rawServer.FindAllStringSubmatch(command, -1) {
		host := strings.Trim(m[1], "[]")
		ip, err := netip.ParseAddr(host)
		switch {
		case err != nil && !strings.Contains(host, ".") && strings.ContainsAny(host, "0123456789") && len(host) >= 8:
			return true // 0x2d099403 or 755606531
		case err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate():
			return true
		}
	}
	return false
}
