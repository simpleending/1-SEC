// Package redact takes keys, tokens and passwords out of text that is shown or
// stored. It knows common forms only, so it lowers the risk and is no promise.
package redact

import (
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
	// name=value, "name": "value" and --name value
	named   = regexp.MustCompile(`(?i)([\w.-]*(?:passw(?:or)?d|passphrase|pwd|secret|tokens?(?:[_.-]|\b)|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential|signature|cookie)[\w.-]*["']?\s*[:=]\s*|--?[\w-]*(?:passw(?:or)?d|passphrase|secret|token|api-?key|access-?key)[\w-]*\s+)("[^"\n]*"|'[^'\n]*'|[^\s"'&;,|)}\]]+)`)
	login   = regexp.MustCompile(`(\s(?:-u|--user)[ =]?)["']?[^\s:"']+:[^\s"']+["']?`)
	keyName = regexp.MustCompile(`(?i)passw(or)?d|passphrase|^pwd$|secret|token$|^tokens?$|api[_-]?key|access[_-]?key|private[_-]?key|^(x-)?auth(orization)?$|credential|^cookie$|signature`)
	longRun = regexp.MustCompile(`[A-Za-z0-9_+=-]{32,}|[A-Za-z0-9+/]{40,}={0,2}`)
	// A name of a variable, and values that are no secret.
	harmless = regexp.MustCompile(`^["']?(\$\{?[\w:.-]+\}?|%\w+%|\$\{\{[^}]*\}\}|\{[\w:.-]+\}|true|false|null|none|yes|no|\d{1,8}|\[hidden\]|\*+)?["']?$`)
)

// Name says if a field, header or variable with this name holds a secret.
func Name(name string) bool { return keyName.MatchString(name) }

// Reference says if the value only points at a secret, such as ${TOKEN}.
func Reference(value string) bool { return harmless.MatchString(strings.TrimSpace(value)) }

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
	text = scheme.ReplaceAllString(text, "${1} "+Hidden)
	text = named.ReplaceAllStringFunc(text, func(found string) string {
		part := named.FindStringSubmatch(found)
		if harmless.MatchString(part[2]) || strings.HasPrefix(part[2], Hidden) || scheme.MatchString(part[2]+" "+Hidden) {
			return found
		}
		return part[1] + Hidden
	})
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
func Value(v any, limit int) any { return value("", v, limit, 0) }

func value(name string, v any, limit, depth int) any {
	if depth > maxDepth {
		return "[too deep]"
	}
	switch x := v.(type) {
	case string:
		if Name(name) && !Reference(x) {
			return Hidden
		}
		return Cut(Text(x), limit)
	case []any:
		out := make([]any, 0, min(len(x), maxItems+1))
		for i, item := range x {
			if i == maxItems {
				return append(out, "[more left out]")
			}
			out = append(out, value(name, item, limit, depth+1))
		}
		return out
	case map[string]any:
		out := make(map[string]any, min(len(x), maxItems+1))
		for k, item := range x {
			if len(out) == maxItems {
				out["[more]"] = "[left out]"
				return out
			}
			out[Cut(Text(k), 200)] = value(k, item, limit, depth+1)
		}
		return out
	case nil, bool:
		return v
	}
	if Name(name) { // a number as a password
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
