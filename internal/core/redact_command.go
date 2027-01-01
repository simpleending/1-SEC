package core

import (
	"regexp"
	"strings"
)

const secretWord = `(?:passw(?:or)?d|passwd|pwd|passphrase|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|account[-_]?key|credentials?|authorization|cookie)`
const secretValue = `(?:(?:bearer|basic|digest)\s+)?(?:"[^"]*"?|'[^']*'?|[^\s"']+)`

var commandSecretRules = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`://[^\s"']*@`), "://" + RedactedValue + "@"},
	// name=value and name: value, also inside quoted headers and JSON.
	{regexp.MustCompile(`(?i)([\w.-]*` + secretWord + `[\w.-]*["']?\s*[=:]\s*)` + secretValue), "${1}" + RedactedValue},
	// --password value
	{regexp.MustCompile(`(?i)((?:^|\s)[-/]{1,2}[\w.-]*` + secretWord + `[\w.-]*["']?\s+)` + secretValue), "${1}" + RedactedValue},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s"']+`), "${1} " + RedactedValue},
	// -uname:password, but not -urlcache, which is another option.
	{regexp.MustCompile(`((?:^|\s)-[uU])(?:"[^"]*"?|'[^']*'?|[^\s"':]+:[^\s"']*)`), "${1}" + RedactedValue},
	{regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?["']?\s+user\s+\S+\s+)[^\s/]\S*`), "${1}" + RedactedValue},
	// net use X: \\server\share password /user:name password
	{regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?["']?\s+use\s[^;|\n]*?\\\\[^\s"']+["']?\s+)(?:"[^"]*"?|'[^']*'?|[^\s/;|*"'][^\s;|]*)`), "${1}" + RedactedValue},
	{regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?["']?\s+use\s[^;|\n]*?/user:(?:"[^"]*"|[^\s;|"]+)\s+)(?:"[^"]*"?|'[^']*'?|[^\s/;|*"'][^\s;|]*)`), "${1}" + RedactedValue},
	{regexp.MustCompile(`(?i)((?:^|\s)[-/]rp\s+)` + secretValue), "${1}" + RedactedValue}, // schtasks
}

var (
	// The value can be name:password or a token.
	userOption       = regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user|-U)(?:=\s*|\s+))(` + secretValue + `)`)
	systemAccount    = regexp.MustCompile(`(?i)^(?:root|postgres|www-data|nobody|daemon|system|administrator)$`)
	shortPassword    = regexp.MustCompile(`((?:^|\s)-[pP])(\s*)("[^"]*"?|'[^']*'?|\S+)`)
	longOpaque       = regexp.MustCompile(`[A-Za-z0-9+_=-]{24,}`)
	attachedPassword = regexp.MustCompile(`(?i)(?:^|[\s"'\\/;&|(])(?:mysql|mariadb|sshpass|7z)`)
)

// RedactCommandLine hides values that look like credentials. It is best effort:
// a program can accept a secret in any position, so an unlabeled short secret
// can remain.
func RedactCommandLine(line string) string {
	line = userOption.ReplaceAllStringFunc(line, func(match string) string {
		part := userOption.FindStringSubmatch(match)
		if systemAccount.MatchString(part[2]) {
			return match // "wsl -u root" says what the command does
		}
		return part[1] + RedactedValue
	})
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
		return part[1] + part[2] + RedactedValue
	})
	return longOpaque.ReplaceAllStringFunc(line, func(match string) string {
		if strings.ContainsAny(match, "0123456789") {
			return RedactedValue
		}
		return match
	})
}
