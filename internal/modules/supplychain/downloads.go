package supplychain

import (
	"net/netip"
	"regexp"
	"strings"
)

var (
	downloader = regexp.MustCompile(`\b(curl|wget)(\.exe)?\s`)
	// The text that a download prints is run at once.
	runsOutput  = regexp.MustCompile("\\b((ba|da|z|k)?sh(\\s+-\\w+)*|eval|source|exec|python[\\d.]*\\s+-c|perl\\s+-e|ruby\\s+-e|node\\s+-e)\\s+[\"']?(\\$\\(|<\\(|\\x60)\\s*(sudo\\s+)?(curl|wget)\\s|(^|[;&|\\s])\\.\\s+<\\(\\s*(curl|wget)\\s")
	intoProgram = regexp.MustCompile(`^[^\n;]*\|\s*(sudo\s+(-\S+\s+)*)?(\S*/)?(python[\d.]*|perl|ruby|node|php|pwsh|powershell)\s*(-\s*)?($|[;&|\n"')])`)
	savedAs     = map[string]*regexp.Regexp{ // -O is the name of the file for wget, and for curl it stands alone
		"curl": regexp.MustCompile(`\s(?:-\w*o|--output|\d?>)[ =]?\s*["']?([\w$./{}~:-]+)`),
		"wget": regexp.MustCompile(`\s(?:-\w*O|--output-document|\d?>)[ =]?\s*["']?([\w$./{}~:-]+)`),
	}
	keepsName = regexp.MustCompile(`\s(-\w*O|--remote-name)`)
	lastPart  = regexp.MustCompile(`\b(?:https?|ftp)://[^\s"'?#;|&]*/([^\s"'?#;|&/]+)`)
	// A key of the build server as part of an address or of the text it sends.
	// Signing in to an API with it is ordinary.
	signsIn  = regexp.MustCompile(`\s(-H|--header|-u|--user)[ =]?\s*("[^"]*"|'[^']*'|\S+)`)
	sendsKey = regexp.MustCompile(`(\?|\s-d\b|\s-F\b|\s--data|\s--form|\s--post-data|://[^\s/"'@]+/)[^\n]*\$\{?\{?\s*(secrets\.)?(GITHUB|GH|NPM|NODE_AUTH|PYPI|TWINE|CARGO|DOCKER|AWS|AZURE|GOOGLE|SSH)\w*(TOKEN|SECRET|KEY|PASS)|` +
		`\s(-T|--upload-file|--post-file|(-d|--data\S*|-F|--form)[^\n;|]*[@<])[ =]?\s*["']?\S*(\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.ssh/|\.aws/|\.kube/|\.docker/config|\bid_(rsa|ed25519)|/etc/(passwd|shadow))`)
	rawServer = regexp.MustCompile(`(?i)\b(?:https?|ftp)://(?:[^\s/@"']*@)?(\[[0-9a-f:.]+\]|[0-9a-fx.]+)(?:[:/?\s"']|$)`)
)

// runsDownload looks at what a build step does with curl and wget: nearly every
// one fetches a tool or a file, and few run what came without looking at it,
// ask a server that has no name or send a key away.
func runsDownload(content string) bool {
	if !strings.Contains(content, "curl") && !strings.Contains(content, "wget") {
		return false
	}
	content = strings.ReplaceAll(content, "\\\n", "  ")
	if runsOutput.MatchString(content) {
		return true
	}
	const most, near = 200, 4000
	for _, at := range downloader.FindAllStringIndex(content, most) {
		line := content[at[0]:]
		behind := line[:min(len(line), near)]
		if end := strings.IndexByte(line, '\n'); end >= 0 {
			line = line[:end]
		}
		line = line[:min(len(line), near)]
		command := line
		if end := strings.IndexAny(line, "|;"); end >= 0 {
			command = line[:end]
		}
		if intoProgram.MatchString(line) || sendsKey.MatchString(signsIn.ReplaceAllString(command, " ")) || namelessServer(command) {
			return true
		}
		tool := content[at[0]:][:4]
		m := savedAs[tool].FindStringSubmatchIndex(command)
		if m == nil && (tool == "wget" || keepsName.MatchString(command)) {
			m = lastPart.FindStringSubmatchIndex(command)
		}
		if m != nil && runsFile(behind[m[3]:], command[m[2]:m[3]]) {
			return true
		}
	}
	return false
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
