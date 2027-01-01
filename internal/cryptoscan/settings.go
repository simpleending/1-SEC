package cryptoscan

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The TLS settings of nginx, Apache and OpenSSL that are read. Other settings
// of the files are not looked at and never repeated.
var tlsSetting = regexp.MustCompile(`(?im)^[ \t]*(ssl_protocols|ssl_ciphers|ssl_ecdh_curve)[ \t]+([^;\r\n#]{1,1000});|^[ \t]*(SSLProtocol|SSLCipherSuite)[ \t]+([^\r\n#]{1,1000})|^[ \t]*SSLOpenSSLConfCmd[ \t]+(Groups|Curves)[ \t]+([^\r\n#]{1,1000})|^[ \t]*(MinProtocol|TLS\.MinProtocol|CipherString|Groups|Curves)[ \t]*=[ \t]*([^\r\n#]{1,1000})`)

type setting struct{ name, value string }

func readSettings(data []byte) (found []setting) {
	for _, m := range tlsSetting.FindAllSubmatch(data, 200) {
		for i := 1; i+1 < len(m); i += 2 {
			if len(m[i]) > 0 {
				found = append(found, setting{strings.ToLower(string(m[i])), strings.Trim(strings.TrimSpace(string(m[i+1])), `"'`)})
			}
		}
	}
	return found
}

// judge returns the check that a setting belongs to, and what is wrong with it.
// An empty reason means nothing is. open is true when the value does not say
// enough.
func (s setting) judge() (id, severity, reason string, open bool) {
	switch s.name {
	case "ssl_protocols", "sslprotocol":
		return "config-tls-versions", oldVersions(versionsOf(s)), versionReason(s), false
	case "minprotocol", "tls.minprotocol":
		if old := slices.Contains([]string{"none", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}, strings.ToLower(s.value)); old {
			return "config-tls-versions", Medium, fmt.Sprintf("the oldest allowed version is %s", s.value), false
		}
		return "config-tls-versions", "", "", false
	case "ssl_ciphers", "sslciphersuite", "cipherstring":
		bad, open := weakCiphers(s.value)
		if len(bad) > 0 {
			return "config-ciphers", High, "the list allows " + some(bad), false
		}
		return "config-ciphers", "", "", open
	}
	groups := groupNames(s.value)
	if len(groups) == 0 || len(groups) == 1 && (groups[0] == "auto" || groups[0] == "DEFAULT") {
		return "config-hybrid-exchange", "", "", true
	}
	for _, g := range groups {
		if a := Read(g); a.Exchange && (a.Class == Hybrid || a.Class == PostQuantum) {
			return "config-hybrid-exchange", "", "", false
		}
	}
	return "config-hybrid-exchange", Low, fmt.Sprintf("the list %s has no group that resists a quantum computer", some(groups)), false
}

func groupNames(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(":/, ?*-", r) })
}

// versionsOf lists the TLS versions that a setting leaves on. Apache adds and
// removes versions from left to right, nginx names them.
func versionsOf(s setting) []string {
	on := []string{}
	for _, word := range strings.Fields(strings.ToLower(s.value)) {
		names := []string{strings.TrimLeft(word, "+-")}
		if names[0] == "all" {
			names = []string{"tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
		}
		switch {
		case word[0] == '-':
			on = slices.DeleteFunc(on, func(v string) bool { return slices.Contains(names, v) })
		case word[0] == '+' || s.name == "ssl_protocols":
			on = append(on, names...)
		default:
			on = names
		}
	}
	return on
}

func oldVersions(on []string) string {
	switch {
	case slices.Contains(on, "sslv2") || slices.Contains(on, "sslv3"):
		return High
	case slices.Contains(on, "tlsv1") || slices.Contains(on, "tlsv1.0") || slices.Contains(on, "tlsv1.1"):
		return Medium
	}
	return ""
}

func versionReason(s setting) string {
	on := versionsOf(s)
	if oldVersions(on) == "" {
		return ""
	}
	return "these versions are on: " + strings.Join(on, " ")
}

// weakCiphers reads an OpenSSL cipher list. It knows what a name adds, not what
// the installed OpenSSL then makes of a word such as ALL.
func weakCiphers(value string) (bad []string, open bool) {
	words := strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(": ,", r) })
	never := map[string]bool{}
	for _, w := range words {
		if w[0] == '!' {
			never[strings.ToUpper(w[1:])] = true
		}
	}
	for _, w := range words {
		up := strings.ToUpper(w)
		switch {
		case up[0] == '!' || up[0] == '-' || up[0] == '+':
		case up == "@SECLEVEL=0" || strings.HasSuffix(up, "@SECLEVEL=0"):
			bad = append(bad, "security level 0, which turns off OpenSSL's own limits")
		case up == "ALL" || up == "COMPLEMENTOFALL" || up == "MEDIUM":
			open = open || !(never["RC4"] && never["3DES"])
		default:
			for _, part := range []string{"RC4", "3DES", "DES", "MD5", "RC2", "ENULL", "NULL", "ANULL", "ADH", "AECDH", "EXPORT", "EXP", "LOW"} {
				if slices.Contains(strings.FieldsFunc(up, func(r rune) bool { return r == '-' || r == '+' || r == '_' }), part) && !never[part] && !never[up] {
					bad = append(bad, w)
					break
				}
			}
			if strings.Contains(up, "DES-CBC3") && !never["3DES"] && !slices.Contains(bad, w) {
				bad = append(bad, w)
			}
		}
	}
	return bad, open
}
