package core

import (
	"encoding/json"
	"mime"
	"net/url"
	"regexp"
	"strings"
)

const hiddenValue = "REDACTED"

var (
	// Names of form fields that no head line has. ?code= ends a sign-in at another site.
	secretField = regexp.MustCompile(`(?i)^(?:code|cvv2?|cvc2?|ssn|iban|tan|assertion|jsessionid|phpsessid|sessionid|sess|(?:credit_?)?card(?:[-_]?(?:no|number))?|cc[-_]?(?:no|number|num))$|(?:^|[-_])(?:pwd|pass|passcode|mfa|totp)(?:$|[-_])|pwd$|(?:Pin|Otp)$`)
	sizeLetter  = regexp.MustCompile(`([a-z0-9])([A-Z])`)

	namedValue = regexp.MustCompile(`("(?:[^"\\]|\\.)*"|[\w.-]+)((?:\\+")?\s*:\s*)(\\+"(?:[^"\\]|\\+[^"\\])*(?:\\+"|$)|"(?:[^"\\]|\\.)*(?:"|$)|\[[^\]]*(?:\]|$)|[^\s,}\]\[{"\\]+)`)
	elementXML = regexp.MustCompile(`(?s)(<([\w:.-]+)(?:\s[^<>]*)?>)((?:<!\[CDATA\[.*?(?:\]\]>|$)|[^<])+)`)
	fieldXML   = regexp.MustCompile(`([\w:.-]+)(\s*=\s*)("[^"]*(?:"|$)|'[^']*(?:'|$))`)
	emptyLine  = regexp.MustCompile(`\r?\n\r?\n`)
	partName   = regexp.MustCompile(`(?i)\bname\s*=\s*"?([^";\r\n]*)`)
)

// SecretField is SecretHeader for the fields of forms, addresses and documents.
func SecretField(name string) bool {
	name = strings.TrimSpace(name)
	return secretField.MatchString(name) || SecretHeader(sizeLetter.ReplaceAllString(name, "${1}_$2")) || SecretHeader(name)
}

// HideSecretValues takes the values of passwords, keys and tokens out of the body
// of a request. keep may ask for a value to stay, because the attack is in it.
func HideSecretValues(body, contentType string, keep func(value string) bool) string {
	media, params, _ := mime.ParseMediaType(contentType)
	start := strings.TrimLeft(body, "\ufeff \t\r\n")
	switch {
	case strings.HasPrefix(media, "multipart/") && params["boundary"] != "":
		parts := strings.Split(body, "--"+params["boundary"])
		for i, part := range parts {
			gap := emptyLine.FindStringIndex(part)
			if gap == nil {
				continue
			}
			head, text := part[:gap[1]], part[gap[1]:]
			secret := false
			for _, name := range partName.FindAllStringSubmatch(head, 5) {
				secret = secret || SecretField(name[1])
			}
			if secret && !keep(text) {
				parts[i] = head + hiddenValue + "\r\n"
			} else if !secret && strings.ContainsAny(text[:min(len(text), 20)], "{[<") {
				parts[i] = head + HideSecretValues(text, "", keep)
			}
		}
		return strings.Join(parts, "--"+params["boundary"])
	case strings.HasPrefix(start, "<"):
		body = fieldXML.ReplaceAllStringFunc(body, func(pair string) string {
			p := fieldXML.FindStringSubmatch(pair)
			if !secretXML(p[1]) || keep(p[3]) {
				return pair
			}
			return p[1] + p[2] + p[3][:1] + hiddenValue + p[3][:1]
		})
		return elementXML.ReplaceAllStringFunc(body, func(element string) string {
			p := elementXML.FindStringSubmatch(element)
			if !secretXML(p[2]) || strings.TrimSpace(p[3]) == "" || keep(p[3]) {
				return element
			}
			return p[1] + hiddenValue
		})
	case strings.HasPrefix(start, "{") || strings.HasPrefix(start, "["):
		return hideNamed(body, keep)
	}
	body = hidePairs(body, keep)
	if strings.Contains(body, "{") { // GraphQL that was sent as it is
		body = hideNamed(body, keep)
	}
	return body
}

func secretXML(name string) bool { return SecretField(name[strings.LastIndexByte(name, ':')+1:]) }

// HideSecretsInAddress does the same for an address, or a part behind its "?".
func HideSecretsInAddress(address string, keep func(value string) bool) string {
	page, query, asked := strings.Cut(address, "?")
	if strings.Contains(page, ";") { // /shop;jsessionid=...
		parts := strings.Split(page, "/")
		for i := range parts {
			parts[i] = hideList(parts[i], ";", keep)
		}
		page = strings.Join(parts, "/")
	}
	if asked {
		page += "?" + hidePairs(query, keep)
	}
	return page
}

func hidePairs(text string, keep func(string) bool) string { return hideList(text, "&", keep) }

func hideList(text, between string, keep func(string) bool) string {
	parts := strings.Split(text, between)
	for i, part := range parts {
		name, value, ok := strings.Cut(part, "=")
		plain, err := url.QueryUnescape(FixPercent(name))
		if !ok || value == "" || err != nil {
			continue
		}
		plain, _, _ = strings.Cut(plain[strings.LastIndexAny(strings.TrimRight(plain, "]"), ".[")+1:], "]") // user[password]
		if SecretField(plain) {
			if !keep(value) {
				parts[i] = name + "=" + hiddenValue
			}
			continue
		}
		if inner, err := url.QueryUnescape(FixPercent(value)); err == nil && strings.HasPrefix(strings.TrimSpace(inner), "{") {
			if hidden := hideNamed(inner, keep); hidden != inner {
				parts[i] = name + "=" + url.QueryEscape(hidden)
			}
		}
	}
	return strings.Join(parts, between)
}

// hideNamed works on JSON, also broken JSON, on GraphQL, and on either of them
// inside a JSON text.
func hideNamed(text string, keep func(string) bool) string {
	return namedValue.ReplaceAllStringFunc(text, func(pair string) string {
		p := namedValue.FindStringSubmatch(pair)
		name := p[1]
		if name[0] == '"' {
			if json.Unmarshal([]byte(name), &name) != nil {
				name = strings.Trim(p[1], `"`)
			}
		}
		quote := p[3][:len(p[3])-len(strings.TrimLeft(p[3], `\"`))]
		if SecretField(name) {
			if keep(p[3]) {
				return pair
			}
			if quote == "" {
				quote = `"`
			}
			return p[1] + p[2] + quote + hiddenValue + quote
		}
		if quote == `"` && strings.Contains(p[3], `\"`) {
			return p[1] + p[2] + `"` + hideNamed(p[3][1:], keep)
		}
		return pair
	})
}
