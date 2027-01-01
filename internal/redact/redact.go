// Package redact takes keys, tokens and passwords out of text that is shown or
// stored. It knows common forms only, so it lowers the risk and is no promise.
package redact

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Hidden stands where a secret was.
const Hidden = "[hidden]"

const (
	maxText  = 64 << 10
	maxDepth = 20
	maxItems = 200
)

var (
	known = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_\w{16,}|\bglpat-[\w-]{16,}|\bxox[a-z]-[\w-]{10,}|\bxapp-[\w-]{10,}` +
		`|\bsk-[A-Za-z0-9_-]{16,}|\b(sk|rk|pk|whsec)_(live|test)_\w{10,}|\bwhsec_[\w+/=]{16,}|\bAIza[\w-]{30,}|\bya29\.[\w.-]{16,}|\beyJ[\w-]{8,}\.[\w-]{8,}(\.[\w-]*)?` +
		`|\bhv[sb]\.[\w-]{16,}|\bnpm_\w{20,}|\bpypi-[\w-]{20,}|\bdckr_pat_[\w-]{16,}|\bAGE-SECRET-KEY-\w{20,}|\bSG\.[\w-]{10,}\.[\w-]{10,}|\b(hf|gsk|r8|ntn|figd|lin_api|shpat|dop_v1|xai|tvly|secret)[_-]\w{16,}`)
	keyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`)
	inURL    = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/@"'<>]+@`)
	scheme   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}`)
	// The value of these headers has several parts, so all of it goes.
	header = regexp.MustCompile(`(?i)\b(?:(?:proxy-)?authorization|(?:set-)?cookie)(\\?["'])?\s*:\s*`)
	// name=value, "name": "value", 'name' => 'value' and --name value
	named  = regexp.MustCompile(`(?i)((?:` + word + `|[\w.-]*[_-]pass)\\?["']?\]?\s*(?:=>|:=|={1,3}|:)\s*|--?[\w-]*(?:passw(?:or)?d|passphrase|secret|token|api-?key|access-?key)[\w-]*\s+)` + value)
	quoted = regexp.MustCompile(`^` + value)
	pin    = regexp.MustCompile(`(?i)((?:\b|_)(?:pin|otp|passcode)\\?["']?\s*[:=]\s*\\?["']?)\d{4,12}\b`)
	// Other forms, each with the part before the value and the value.
	forms = []*regexp.Regexp{
		regexp.MustCompile(`(?i)([?&](?:amp;)?(?:sig|key|auth|pass)=)([^\s"'&<>]+)`),
		// define('NAME', 'value'), Set("name", "value") and ["--name", "value"]
		regexp.MustCompile(`(?i)((?:\(\s*\\?["']|["']--?)` + word + `\\?["']\s*,\s*)` + value),
		// a list of names and values, as in Kubernetes
		regexp.MustCompile(`(?i)(\b(?:name|key)\\?["']?\s*[:=]\s*\\?["']?` + word + `\\?["']?\s*,?\s*\\?["']?value\\?["']?\s*[:=]\s*)` + value),
		// <password>value</password>, and <key>password</key><string>value</string>
		regexp.MustCompile(`(?is)(<(?:\w+:)?` + word + `(?:\s[^<>]*)?>\s*)(<!\[CDATA\[.*?\]\]>|[^<>]+)`),
		regexp.MustCompile(`(?i)(<(?:name|key)>\s*` + word + `\s*</(?:name|key)>\s*<(?:value|string)>)([^<>]+)`),
		// <add key="password" value="value"/>
		regexp.MustCompile(`(?i)(<[^<>]*\s(?:key|name|id|type)\s*=\s*["']` + word + `["'][^<>]*?\svalue\s*=\s*)("[^"]*"|'[^']*')`),
		regexp.MustCompile(`(?i)(<[^<>]*\svalue\s*=\s*)("[^"]*"|'[^']*')([^<>]*?\s(?:key|name|id|type)\s*=\s*["']` + word + `["'])`),
		// programs that take a password right after -p
		regexp.MustCompile(`((?i:\b(?:mysql\w*|mariadb[\w-]*|7za?)(?:\.exe)?["']?\s)(?:[^\n|;&]*?\s)?-p)("[^"\n]*"?|'[^'\n]*'?|[^\s"']+)`),
		regexp.MustCompile(`(\bsshpass\s+(?:-[a-zA-Z]\s+)*-p\s*)` + value),
	}
	login   = regexp.MustCompile(`(\s(?:-u|--user)[ =]?)["']?[^\s:"']+:[^\s"']+["']?`)
	keyName = regexp.MustCompile(`(?i)passw(or)?d|passphrase|passcode|^pwd$|[_-]pass$|(^|[_-])(pin|otp)$|secret|token$|^tokens?$|(api|access|private|account)[_-]?key|^(proxy-|x-)?auth(orization)?$|credential|^(set-)?cookie$|signature`)
	longRun = regexp.MustCompile(`[A-Za-z0-9_+=-]{32,}|[A-Za-z0-9+/]{40,}={0,2}`)
	// A name of a variable, and values that are no secret.
	harmless = regexp.MustCompile(`(?i)^\\?["']?(?:(?:bearer|basic|token)\s+)?(\$\{?[\w:.-]+\}?|%\w+%|\$\{\{[^}]*\}\}|\{[\w:.-]+\}|true|false|null|none|yes|no|\[hidden\]|\*+|[{\[(]+)?\\?["']?$`)
	number   = regexp.MustCompile(`^\\?["']?\d{1,8}\\?["']?$`)
	camel    = regexp.MustCompile(`([a-z])([A-Z])`)
	measure  = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:min|max|len|length|size|count|limit|ttl|age|expiry|expires|expiration|timeout|days|hours|minutes|seconds|rounds|interval|rotation|retries|attempts|budget|tokens)(?:[^a-z]|$)`)
)

const (
	word = `[\w.-]*(?:passw(?:or)?d|passphrase|pwd|secret|tokens?(?:[_.-]|\b)|(?:api|access|private|account)[_-]?key|authorization|credential|signature|cookie)[\w.-]*`
	// A text in quotes, also with \" inside or around it, or up to the next space.
	value = `(\\+"[^"\n]*"?|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|"[^"\n]*"?|'[^'\n]*'?|(?:(?i:bearer|basic|token)\s+)?[^\s"'&;,|)}\]]+)`
)

// Name says if a field, header or variable with this name holds a secret.
func Name(name string) bool { return keyName.MatchString(name) }

// Reference says if the value under this name only points at a secret, such as
// ${TOKEN}, or is an ordinary number, as in max_tokens. A password can be a
// number too.
func Reference(name, value string) bool {
	value = strings.TrimSpace(value)
	return harmless.MatchString(value) || number.MatchString(value) && measure.MatchString(camel.ReplaceAllString(name, "${1}_${2}"))
}

// Secret says if the text holds something that looks like a key.
func Secret(text string) bool { return Text(text) != clip(text) }

func clip(text string) string {
	if len(text) > maxText {
		text = text[:maxText] + "..."
	}
	return strings.ToValidUTF8(text, "?")
}

// Text returns the text, at most 64 KB of it, without the secrets it knows.
func Text(text string) string {
	text = clip(text)
	text = keyBlock.ReplaceAllString(text, Hidden)
	text = known.ReplaceAllString(text, Hidden)
	text = inURL.ReplaceAllString(text, "${1}"+Hidden+"@")
	text = headers(text)
	text = scheme.ReplaceAllString(text, "${1} "+Hidden)
	for _, form := range append(forms, named) {
		text = form.ReplaceAllStringFunc(text, func(found string) string {
			part := form.FindStringSubmatch(found)
			if Reference(part[1], part[2]) || strings.HasPrefix(part[2], strings.TrimSuffix(Hidden, "]")) {
				return found
			}
			return part[1] + Hidden + strings.Join(part[3:], "")
		})
	}
	text = pin.ReplaceAllString(text, "${1}"+Hidden)
	text = login.ReplaceAllString(text, "${1}"+Hidden)
	return longRun.ReplaceAllStringFunc(text, func(run string) string {
		if random(run) {
			return Hidden
		}
		parts := strings.Split(run, "/")
		for i, part := range parts {
			if len(part) >= 32 && random(part) {
				parts[i] = Hidden
			}
		}
		return strings.Join(parts, "/")
	})
}

// headers hides the values up to the quote that closes the header, or up to the
// end of the line.
func headers(text string) string {
	var out strings.Builder
	for {
		at := header.FindStringSubmatchIndex(text)
		if at == nil {
			out.WriteString(text)
			return out.String()
		}
		rest, end := text[at[1]:], 0
		switch {
		case at[2] < 0 && at[0] > 0 && strings.ContainsRune(`"'`, rune(text[at[0]-1])): // 'Authorization: value'
			end = strings.IndexAny(rest, text[at[0]-1:at[0]]+"\n")
		case at[2] >= 0 || strings.HasPrefix(rest, `"`) || strings.HasPrefix(rest, "'"): // "Authorization": "value"
			if found := quoted.FindStringIndex(rest); found != nil {
				end = found[1]
			}
		default:
			end = strings.IndexByte(rest, '\n')
		}
		if end < 0 {
			end = len(rest)
		}
		out.WriteString(text[:at[1]])
		if kept := rest[:end]; harmless.MatchString(strings.TrimSpace(kept)) {
			out.WriteString(kept)
		} else {
			out.WriteString(Hidden)
		}
		text = rest[end:]
	}
}

// random tells a key from a path, a long word and a checksum.
func random(run string) bool {
	if strings.Count(run, "/") > 2 || !strings.ContainsAny(run, "0123456789") ||
		strings.ToLower(run) == run || strings.ToUpper(run) == run {
		return false
	}
	var count [128]float64
	for i := 0; i < len(run); i++ {
		count[run[i]]++
	}
	bits := 0.0
	for _, n := range count {
		if n > 0 {
			bits -= n / float64(len(run)) * math.Log2(n/float64(len(run)))
		}
	}
	return bits > 4.2
}

// Value returns a copy of a JSON value without secrets. Strings are cut to
// limit characters, and very long lists are cut with a note.
func Value(v any, limit int) any { return clean("", v, limit, 0) }

// clean takes the name from the field around the value.
func clean(name string, v any, limit, depth int) any {
	if depth > maxDepth {
		return "[too deep]"
	}
	switch x := v.(type) {
	case string:
		if Name(name) && !Reference(name, x) {
			return Hidden
		}
		return Cut(Text(x), limit)
	case []any:
		out := make([]any, 0, min(len(x), maxItems+1))
		for i, item := range x {
			if i == maxItems {
				return append(out, "[more left out]")
			}
			inside := name
			if i > 0 {
				if option, ok := x[i-1].(string); ok && strings.HasPrefix(option, "-") && Name(strings.TrimLeft(option, "-")) { // "--token", "value"
					inside = option[1:]
				}
			}
			out = append(out, clean(inside, item, limit, depth+1))
		}
		return out
	case map[string]any:
		out := make(map[string]any, min(len(x), maxItems+1))
		label, _ := x["name"].(string)
		if label == "" {
			label, _ = x["key"].(string)
		}
		for k, item := range x {
			if len(out) == maxItems {
				out["[more]"] = "[left out]"
				return out
			}
			inside := k
			if Name(name) && !Name(k) {
				inside = name
			} else if strings.EqualFold(k, "value") && Name(label) { // {"name": "DB_PASSWORD", "value": ...}
				inside = label
			}
			out[Cut(Text(k), 200)] = clean(inside, item, limit, depth+1)
		}
		return out
	case nil, bool:
		return v
	}
	if Name(name) && !Reference(name, fmt.Sprint(v)) { // a number as a password
		return Hidden
	}
	return v
}

// Cut shortens text to at most limit bytes and keeps its characters whole.
func Cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit] + "..."
}
