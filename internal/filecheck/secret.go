package filecheck

import (
	"regexp"
	"strings"
	"unicode"
)

// This file decides if a text is a secret that somebody wrote down.

var (
	passwordNameRX = regexp.MustCompile(`(?i:PASSWORDS?|PASSWD|PASSPHRASE|(?:^|[_.-])(?:PASS|PW))[_-]?\d{0,2}$|(?i:[_.-]PWD)\d{0,2}$|[a-z](?:Pass|Pwd)$`)
	secretNameRX   = regexp.MustCompile(`(?i)(?:SECRET|TOKEN|CREDENTIALS?|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?KEY|APP_KEY|(?:SECRET|ENCRYPTION|SIGNING|MASTER|JWT)_?KEY(?:_BASE)?)[_-]?\d{0,2}$`)
	// These hold the name of a Secret object, not its content.
	pointerNameRX = regexp.MustCompile(`(?i)(?:PULL|TLS|CERT|CERTIFICATE|INGRESS)_?SECRET$`)

	// Forms that the makers of these keys publish, so that a leak can be found.
	tokenRX = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_[A-Za-z0-9_]{50,}|\bgl(?:pat|rt|dt)-[A-Za-z0-9_-]{20}|\bxox[abeprs]-[0-9A-Za-z-]{20}|\bxapp-\d-[0-9A-Za-z-]{20}` +
		`|\b[sr]k_live_[0-9A-Za-z]{20}|\bsk-(?:ant|proj|svcacct|or)-[\w-]{20}|\bnpm_[A-Za-z0-9]{36}|\bpypi-AgEI[\w-]{20}|\bdckr_[op]at_[\w-]{20}|\bhf_[A-Za-z]{30}|\bhv[sb]\.[\w-]{20}|\bSG\.[\w-]{16,}\.[\w-]{16,}` +
		`|hooks\.slack\.com/services/T\w+/B\w+/\w{16}|\bAccountKey=[A-Za-z0-9+/]{60}|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----`)
	loginRX = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^\s/:@$"']*):([^\s/@$(<{"']+)@([^\s/:"']*)`)

	// A value that only says where the secret is, or that is no secret at all.
	elsewhereRX = regexp.MustCompile(`(?i)^(?:true|false|yes|no|on|off|none|null|nil|\d{1,3}|<.*>|\$.*|/(?:run|var|etc|mnt|vault|secrets|opt|tmp|app|home)(?:/.*)?|/\S*\.(?:json|pem|key|crt|txt|ya?ml)|file:.*|vault:.*|op://.*|ssm:.*|arn:.*|\{\{resolve:.*|[a-z]+://[^:@]*|(?:secrets?|kv|vault|ssm|projects)/[\w.-]+(?:/[\w.-]+)*)$`)
	// The name of an object: words with hyphens that say what it is, or a path.
	objectNameRX = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[-.][a-z0-9]+)+$`)
	objectPathRX = regexp.MustCompile(`^[a-z0-9_.-]+(?:/[a-z0-9_.-]+)+$`)
	objectWordRX = regexp.MustCompile(`secret|cred|token|tls|cert|auth|key|password|login|regcred`)

	// A password inside a longer text, such as the address of a database.
	insideRX   = regexp.MustCompile(`(?i)(?:^|[\s;,?&"'])(?:-D|--?)?[\w.-]*(?:password|passwd|pwd)=["']?([^\s;,&"']+)`)
	assignedRX = regexp.MustCompile(`(?:^|[\s;&|("'])([A-Za-z_]\w*)=("[^"\n]*"|'[^'\n]*'|[^\s;&|"')]+)`)
	standInRX  = regexp.MustCompile(`(?i)dummy|placeholder|change-?_?me|fake|example|build|test|localhost|postgres|x{4}`)
)

// secretName says if a setting with this name should hold a secret.
func secretName(name string) bool {
	return (passwordNameRX.MatchString(name) || secretNameRX.MatchString(name)) && !pointerNameRX.MatchString(name)
}

// writtenSecret says if a setting with this name holds a secret as plain text. It is
// unclear for a value that can also be the name of a Secret object.
func writtenSecret(name, text string) answer {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return no
	case tokenRX.MatchString(text) || loginRX.MatchString(text):
		return yes
	case inside(text):
		return yes
	case !secretName(name) || elsewhereRX.MatchString(text):
		return no
	case passwordNameRX.MatchString(name):
		if strings.HasPrefix(text, "/") && strings.HasSuffix(strings.ToUpper(name), "PWD") {
			return no // a working folder
		}
		return yes
	case strings.HasSuffix(strings.ToUpper(name), "TOKEN") && len(text) < 8 && strings.Trim(text, "0123456789") == "":
		return no // a number of tokens
	case objectNameRX.MatchString(text) && objectWordRX.MatchString(text), objectPathRX.MatchString(text):
		return unclear
	}
	return yes
}

func inside(text string) bool {
	for _, m := range insideRX.FindAllStringSubmatch(text, -1) {
		if !elsewhereRX.MatchString(m[1]) && !strings.ContainsAny(m[1], "${<*%") {
			return true
		}
	}
	return false
}

// secretIn looks for a secret in a command or a file and says what it is, without the
// secret. Values that are made up for a build are common there, so a password must
// look like a real one.
func secretIn(text string) string {
	if tokenRX.MatchString(text) {
		return "a key or token"
	}
	for _, m := range loginRX.FindAllStringSubmatch(text, -1) {
		if !standInRX.MatchString(m[1]+" "+m[2]) && m[1] != m[2] && m[3] != "localhost" && !strings.HasPrefix(m[3], "127.") {
			return "the login of an address"
		}
	}
	for _, m := range assignedRX.FindAllStringSubmatch(text, -1) {
		if value := strings.Trim(m[2], `"'`); random(value) && writtenSecret(m[1], value) == yes {
			return "the value of " + clip(m[1], 60)
		}
	}
	return ""
}

// random says if a text looks made by a machine.
func random(s string) bool {
	return len(s) >= 16 && strings.ContainsFunc(s, unicode.IsDigit) && strings.ContainsFunc(s, unicode.IsLetter) && !strings.ContainsAny(s, "$ `") && !standInRX.MatchString(s)
}

// secret adds the answer about one setting. It is left out when the same value was
// already reported where it is written.
func (t *tally) secret(at *value, name string, a answer, repeated bool) {
	switch {
	case repeated || a == no || a == absent:
	case a == yes:
		t.fail(at, "the value of %s is written here", clip(name, 100))
	default:
		t.unknown(at, "%s holds a secret or only the name of one", clip(name, 100))
	}
}
