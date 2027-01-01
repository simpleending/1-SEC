package runtime

// Decides which lines of a changed file an alert may show. Too much hidden is
// better than one secret shown.

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// neverShown are files whose contents may be a secret as a whole, or that hold
// passwords in a form that only their program understands.
var neverShown = regexp.MustCompile(`(?i)(^|/)(g?shadow-?|\.env[^/]*|[^/]*\.env|[^/]*(secret|credential|passw(or)?d|token|private)[^/]*|\.netrc|\.pgpass|\.my\.cnf|\.htpasswd|\.git-credentials|\.npmrc|\.pypirc|id_[^/]*|ssh_host_[^/]*_key|[^/]*\.(key|pem|p12|pfx|jks|kdbx?|keytab|ppk|gpg|ovpn|asc)|wpa_supplicant[^/]*|sam|security|system` +
	`|wp-config[^/]*|(settings|config|configuration|local|env|parameters|database|databases|db)[^/]*\.(php|inc|ya?ml|json|py|rb)[^/]*|[^/]*\.inc\.php|web\.[^/]*config|web\.config[^/]*|appsettings[^/]*|application[^/]*\.(properties|ya?ml)|tomcat-users[^/]*|debian\.cnf|snmpd?[^/]*\.conf|sssd\.conf|userlist\.txt|rndc\.key|[^/]*keyring)$` +
	`|/(ssl/private|system-connections|wireguard|config\.json\.d|\.kube|\.aws|\.docker|\.gnupg|openvpn|letsencrypt)/`)

var plainAccountList = regexp.MustCompile(`^(/private)?/etc/passwd-?$`) // holds no passwords on today's systems

var (
	secretBlock = regexp.MustCompile(`^[A-Za-z0-9+/=]{40,}$`)
	opaqueText  = regexp.MustCompile(`[A-Za-z0-9+/_=.~$-]{20,}`)
	// Whatever follows one of these words may be the secret, in any notation.
	secretWord = regexp.MustCompile(`(?i)passw|passphrase|passcode|(?:\b|[_.-])pass(?:\b|[_.-])|[a-z]pass\b|pwd|secret|token|credential|community|authorization|authtok|api[_-]?key|(?:private|access|account|shared|encryption|signing)[_-]?key|connectionstring|masterauth|identified\s+(?:by|with)|(?:\b|_)(?:psk|pin)\b`)
	// These pass a request on, and nothing secret follows.
	passesOn = regexp.MustCompile(`(?i)\b(?:proxy|fastcgi|uwsgi|grpc|scgi|memcached)_pass\b|\bproxypass\w*`)
	// A call that takes the password by its place, without a word for it.
	takesPassword = regexp.MustCompile(`(?i)\b(?:createuser|usmuser)\b|\b(?:mysqli?(?:_\w*connect)?|pg_p?connect|pdo|ldap_\w*bind|ftp_login|imap_open|\w*(?:login|auth|authenticate|connect|bind|credentials))\s*\(`)
	// A name that often means a secret, and the value behind it.
	secretPair = regexp.MustCompile(`(?i)([^=:\s"',;{<]*(?:key|auth|salt|private|dsn|cookie)[^=:\s"'<]*["']?)(\s*(?::=|=>|[=:])\s*(.+)|(\s+)("[^"]*"?|'[^']*'?|[^\s,;]+))`)
	restOfName = regexp.MustCompile(`^[\w.$-]*`)
	plainValue = regexp.MustCompile(`(?i)^(yes|no|true|false|on|off|none|null|never|always|optional|required|\d{1,3}|/[\w.-]+/[\w./-]*)?$`)
	plainWord  = regexp.MustCompile(`^["']?[A-Za-z]+(-[a-z]+)?["']?$`)
	signInRule = regexp.MustCompile(`(?i)^-?(auth|account|password|session)\s+(required|requisite|sufficient|optional|include|substack|\[[^\]]*\])\s`)
	quotedText = regexp.MustCompile(`"[^"]*"|'[^']*'`)
	heredoc    = regexp.MustCompile(`<<<?[-~]?\s*["']?(\w+)`)
	listHead   = regexp.MustCompile(`^\[[^\]]*\]$`)
)

const aroundValues = " \t\"'`=:>,|([{\\-+;)]}/"

// afterSecret returns where the text behind the first secret word starts, and
// -1 when the line has none.
func afterSecret(line string) int {
	from := 0
	for {
		at := secretWord.FindStringIndex(line[from:])
		if at == nil {
			return -1
		}
		start, end := from+at[0], from+at[1]
		if pass := passesOn.FindStringIndex(line[from:]); pass != nil && from+pass[0] <= start && start < from+pass[1] {
			from += pass[1]
			continue
		}
		return end + len(restOfName.FindString(line[end:]))
	}
}

// shownFileLine is one line as an alert may show it.
func shownFileLine(line string) string {
	line = cleanProcessText(line, 4*maxDiffLine)
	if secretBlock.MatchString(line) || strings.Contains(line, "-----BEGIN") {
		return core.RedactedValue
	}
	rule := signInRule.FindString(line) // "password required ..." is no password, but its options can be
	line = rule + hideSecret(line[len(rule):])
	line = opaqueText.ReplaceAllStringFunc(core.RedactCommandLine(line), func(s string) string {
		letters, digits := 0, 0
		for _, r := range s {
			switch {
			case r >= '0' && r <= '9':
				digits++
			case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
				letters++
			}
		}
		if digits < 3 || letters < 3 || strings.HasPrefix(s, "/") {
			return s
		}
		return core.RedactedValue
	})
	return truncate(line, maxDiffLine)
}

func hideSecret(line string) string {
	markup := strings.HasPrefix(line, "<")
	end := afterSecret(line)
	if call := takesPassword.FindStringIndex(line); call != nil && (end < 0 || call[1] < end) {
		end = call[1]
	}
	if end >= 0 {
		before, rest := line[:end], line[end:]
		if strings.Contains(before, "|") || strings.Contains(before, "<<<") {
			return core.RedactedValue // such as: echo X | passwd
		}
		if markup { // the value can stand before its name
			before = quotedText.ReplaceAllStringFunc(before, func(s string) string {
				if secretWord.MatchString(s) {
					return s
				}
				return `"` + core.RedactedValue + `"`
			})
		}
		if plainValue.MatchString(strings.Trim(rest, strings.Trim(aroundValues, "/"))) {
			return before + rest
		}
		value := strings.TrimLeft(rest, aroundValues)
		return before + rest[:len(rest)-len(value)] + core.RedactedValue
	}
	m := secretPair.FindStringSubmatchIndex(line)
	if m == nil {
		return line
	}
	name, assigned := line[m[2]:m[3]], m[6] >= 0
	from := m[10]
	if assigned {
		from = m[6]
	}
	value := line[from:m[1]]
	switch {
	case markup && strings.EqualFold(name, "key"): // only says that a name follows
		return line
	case plainValue.MatchString(strings.Trim(value, `"' ,;`)), !assigned && plainWord.MatchString(value):
		return line
	}
	return line[:from] + core.RedactedValue + line[m[1]:]
}

// secretLines follows a file from top to bottom, because a name and its value
// can stand on different lines.
type secretLines struct {
	until  string // this text ends the secret
	next   bool   // the next line is hidden in any case
	inside bool   // and so are those that are further in than the name
	indent int
	list   bool // below a heading such as [passwords]
}

func (s *secretLines) shown(raw string) string {
	line := strings.TrimSpace(raw)
	indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
	switch {
	case s.until != "":
		if strings.HasPrefix(line, s.until) {
			s.until = ""
		}
		return core.RedactedValue
	case strings.Contains(line, "-----BEGIN"):
		if !strings.Contains(line, "-----END") {
			s.until = "-----END"
		}
		return core.RedactedValue
	case listHead.MatchString(line):
		*s = secretLines{list: secretWord.MatchString(line)}
		return shownFileLine(line)
	case s.list:
		return core.RedactedValue
	case s.next, s.inside && indent > s.indent:
		s.next = false
		return core.RedactedValue
	}
	s.inside = false
	if end := afterSecret(line); end >= 0 && !strings.HasPrefix(line, "</") && !signInRule.MatchString(line) {
		rest := line[end:]
		if m := heredoc.FindStringSubmatch(rest); m != nil {
			s.until = m[1]
		} else if value := strings.Trim(rest, aroundValues); rest != "" && value == "" && !strings.ContainsAny(rest, ";}") && !strings.Contains(rest, `""`) && !strings.Contains(rest, `''`) {
			s.next, s.inside, s.indent = true, true, indent
		}
	}
	return shownFileLine(line)
}
