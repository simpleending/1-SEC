package runtime

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const maxShownCommandBytes = 2048 // alerts print at most 200

const secretWord = `(?:passw(?:or)?d|passwd|pwd|passphrase|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|account[-_]?key|credentials?|authorization|cookie)`
const secretValue = `(?:(?:bearer|basic|digest)\s+)?(?:"[^"]*"?|'[^']*'?|[^\s"']+)`

var commandSecretRules = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`://[^\s"']*@`), "://" + core.RedactedValue + "@"},
	// name=value and name: value, also inside quoted headers and JSON.
	{regexp.MustCompile(`(?i)([\w.-]*` + secretWord + `[\w.-]*["']?\s*[=:]\s*)` + secretValue), "${1}" + core.RedactedValue},
	// --password value
	{regexp.MustCompile(`(?i)((?:^|\s)[-/]{1,2}[\w.-]*` + secretWord + `[\w.-]*["']?\s+)` + secretValue), "${1}" + core.RedactedValue},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s"']+`), "${1} " + core.RedactedValue},
	{regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user|-U)[=\s]*)` + secretValue), "${1}" + core.RedactedValue},
	{regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?["']?\s+user\s+\S+\s+)[^\s/]\S*`), "${1}" + core.RedactedValue},
}

var (
	shortPassword    = regexp.MustCompile(`((?:^|\s)-[pP])(\s*)("[^"]*"?|'[^']*'?|\S+)`)
	longOpaque       = regexp.MustCompile(`[A-Za-z0-9+_=-]{24,}`)
	attachedPassword = regexp.MustCompile(`(?i)^["']?(?:\S*[\\/])?(?:mysql|mariadb|sshpass|7z)`)
)

// redactCommandLine hides values that look like credentials. It is best effort:
// a program can accept a secret in any position, so an unlabeled short secret
// can remain.
func redactCommandLine(line string) string {
	for _, rule := range commandSecretRules {
		line = rule.re.ReplaceAllString(line, rule.with)
	}
	attached := attachedPassword.MatchString(line)
	line = shortPassword.ReplaceAllStringFunc(line, func(match string) string {
		part := shortPassword.FindStringSubmatch(match)
		number := strings.Trim(part[3], "0123456789") == ""
		word := strings.Trim(part[3], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
		// -p 8080 is a port and -path is another flag, except where -pVALUE is a password.
		if !attached && (number || part[2] == "" && word) {
			return match
		}
		return part[1] + part[2] + core.RedactedValue
	})
	return longOpaque.ReplaceAllStringFunc(line, func(match string) string {
		if strings.ContainsAny(match, "0123456789") {
			return core.RedactedValue
		}
		return match
	})
}

// shownCommandLine is the text an alert may contain. Checks always run on the
// full command line, so hiding a value can never hide an attack.
func shownCommandLine(event *core.SecurityEvent, line string) string {
	if event.Source != processMonitorSource && event.Type != "external_finding" && getStringDetail(event, "reported_by") == "" {
		return line
	}
	if len(line) > maxShownCommandBytes {
		line = line[:maxShownCommandBytes]
		// A value cut in half may no longer look like a secret, so drop it.
		line = line[:strings.LastIndexAny(line, " \t\r\n")+1] + "..."
	}
	return cleanProcessText(redactCommandLine(line), maxCommandLineBytes)
}
