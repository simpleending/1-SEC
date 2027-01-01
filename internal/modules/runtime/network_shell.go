package runtime

import (
	"regexp"
	"slices"
	"strings"
)

// A shell that somebody else controls gets its commands from the network. Bash
// opens a connection by itself through /dev/tcp, which health checks use too:
// they open it, send a line or look at the answer, and run nothing of it.

const (
	wordStart = `(?:^|[\s;&|"'(=\x60])`
	anyShell  = `(?:\S*/)?(?:busybox\s+)?(?:ba|z|k|da|a|mk)?sh`
	anyRunner = `(?:` + anyShell + `|(?:\S*/)?(?:python[\d.]*|perl|ruby|node|php[\d.]*|lua[\d.]*))`
	noScript  = `(?:\s+-(?:-\w[\w-]*|[abdf-mo-zA-Z]*))*\s*` // options only, so that the commands come from the input
	netSource = `(?:/dev/(?:tcp|udp)/|<&\s*\d)`
)

var (
	shellDevice = regexp.MustCompile(`/dev/(tcp|udp)/`)
	// Each of these runs what comes from the connection.
	runsFromDevice = regexp.MustCompile(strings.Join([]string{
		wordStart + anyShell + `\s+(?:-\S+\s+)*-\w*i\b`,
		`(?:^|\D)0\s*[<>]&\s*\d|\s<&1\b|\bexec\s+0?<>?\s*(?:&\s*\d|/dev/)`,
		wordStart + anyRunner + noScript + `\d?(?:<>|<&|<|>&|&>)\s*(?:/dev/(?:tcp|udp)/|\d)`,
		netSource + `[^;\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?` + anyRunner + noScript + `(?:$|[;&|"')<>]|\d[<>])`,
		netSource + `[^;\n]*\|\s*(?:sudo\s+)?xargs\b`,
		`\beval\b|` + wordStart + `(?:source|\.)\s+(?:/dev/|<\()`,
		wordStart + anyRunner + `\s+(?:-\w+\s+)*["']*(?:\$\(|<\(|\x60)[^)]*` + netSource,
		`(?:^|[;&|]|\bdo|\bthen|\s-c)\s*["']*(?:\$\(|\x60)[^)]*` + netSource,
	}, "|"))
	keepsAnswer  = regexp.MustCompile(`\bread\b|\w=["']?(?:\$\(|\x60)[^)]*` + netSource)
	runsVariable = regexp.MustCompile(`(?:\bdo|\bthen|[;&|]|\$\(|\x60)\s*["']*\$\{?\w|` + wordStart + anyShell + `\s+-\w*c\s+["']*\$\{?\w`)
	writtenFile  = regexp.MustCompile(`>>?\s*["']?([^\s;&|"'()<>]+)`)

	deviceUse   = regexp.MustCompile(`[<>]\s*/dev/(tcp|udp)/|[<>]&\s*([3-9]|\d\d)`)
	commandEnd  = regexp.MustCompile(`[;\n|]+|&&|\s&\s`)
	shellCall   = regexp.MustCompile(wordStart + anyShell + `\s+(?:-\S+\s+)*-\w*c\s+`)
	beforeName  = regexp.MustCompile(`^(?:[\s({!"'\x60]+|(?:if|then|elif|else|while|until|do|time|nohup|sudo|command|builtin|env|exec)\s|\w+=(?:["']|\$\(|\x60)*|\$\(|timeout\s+(?:-\S+\s+)*[\d.]+[smhd]?\s)`)
	commandName = regexp.MustCompile(`^[^\s<>|&;"')]+`)
	// They look at an answer or send a text. What sends a file has a rule of its own.
	quietNames = []string{"", ":", "true", "echo", "printf", "cat", "head", "tail", "grep", "egrep", "fgrep", "sed", "cut", "tr", "wc", "read", "test", "[", "[[", "sleep",
		"tar", "base64", "base32", "gzip", "dd", "xxd", "openssl"}

	// A socket whose text is run as a command.
	socketCommands = regexp.MustCompile(`(?i)\b(recv|makefile)\(.*\b(exec|eval|popen|subprocess\.\w+|system|check_output|call|run)\s*\(\s*\[?\s*[^"'\[\]\s)]|` +
		`\b(exec|eval|popen|system|check_output|call|run)\s*\(\s*\[?\s*[^"'\[\]\s)].*\b(recv|makefile)\(`)
	namedPipe      = regexp.MustCompile(`\b(?:mkfifo|mknod)\s`)
	shellAlone     = regexp.MustCompile(wordStart + anyRunner + noScript + `(?:$|[;&|<>"')]|\d[<>])`)
	networkProgram = regexp.MustCompile(`\b(nc|ncat|netcat|telnet|socat|s_client)\b`)
)

func shellThroughNetwork(line string) bool {
	if inlineSocket.MatchString(line) && (shellHandover.MatchString(line) || socketCommands.MatchString(line)) {
		return true
	}
	if at := namedPipe.FindStringIndex(line); at != nil && networkProgram.MatchString(line[at[1]:]) && shellAlone.MatchString(line[at[1]:]) {
		return true
	}
	return shellDevice.MatchString(line) && (runsFromDevice.MatchString(line) ||
		keepsAnswer.MatchString(line) && runsVariable.MatchString(line) || runsWrittenFile(line))
}

// runsWrittenFile reports a command that writes a file and starts it.
func runsWrittenFile(line string) bool {
	for _, m := range writtenFile.FindAllStringSubmatch(line, 20) {
		if strings.HasPrefix(m[1], "/dev/") {
			continue
		}
		rx, err := regexp.Compile(`(?:\bchmod\s[^;&|]*|` + wordStart + anyRunner + `\s+(?:-\w+\s+)*["']?|[;&|]\s*["']?|` + wordStart + `\.\s+)` + regexp.QuoteMeta(m[1]) + `(?:["';&|\s]|$)`)
		if err == nil && rx.MatchString(line) {
			return true
		}
	}
	return false
}

// strangeDeviceUse reports a program other than those of health checks that is
// connected to the network by the shell.
func strangeDeviceUse(line string) bool {
	if !shellDevice.MatchString(line) {
		return false
	}
	for _, command := range commandEnd.Split(line, 100) {
		use := deviceUse.FindStringIndex(command)
		if use == nil {
			continue
		}
		if calls := shellCall.FindAllStringIndex(command[:use[0]], -1); calls != nil {
			command = command[calls[len(calls)-1][1]:]
		}
		for at := beforeName.FindStringIndex(command); at != nil; at = beforeName.FindStringIndex(command) {
			command = command[at[1]:]
		}
		name := commandName.FindString(command)
		if !slices.Contains(quietNames, strings.TrimRight(name[strings.LastIndex(name, "/")+1:], "0123456789")) {
			return true
		}
	}
	return false
}
