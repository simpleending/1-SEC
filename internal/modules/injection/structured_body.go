package injection

import (
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

// The raw field is always checked independently. Also check representations
// that only become visible after parsing. Keep field boundaries and duplicate
// values, never use request-provided names as alert labels.
func bodyValues(raw, contentType string, add func(string)) core.InputState {
	if len(raw) > core.LongText || len(contentType) > 4096 {
		return core.InputTruncated
	}
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return core.InputInconsistent
	}
	if !plainLetters(params["charset"]) {
		return core.InputInconsistent
	}
	const maxParts = 64
	switch {
	case media == "application/json" || strings.HasSuffix(media, "+json"):
		if !utf8.ValidString(raw) {
			return core.InputInconsistent
		}
		// A short unescaped document cannot contribute decoded variants.
		// Bound both token count and depth before using validation alone.
		// Brackets inside strings only send us to the full parser sooner.
		if len(raw) <= maxNestedValues && !strings.Contains(raw, `\`) && strings.Count(raw, "[")+strings.Count(raw, "{") <= 32 {
			if !json.Valid([]byte(raw)) {
				return core.InputInconsistent
			}
			return core.InputReported
		}
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		depth, tokens := 0, 0
		for {
			start := dec.InputOffset()
			token, err := dec.Token()
			if err != nil {
				return core.InputInconsistent
			}
			tokens++
			if tokens > maxNestedValues {
				return core.InputTruncated
			}
			switch v := token.(type) {
			case json.Delim:
				if v == '[' || v == '{' {
					depth++
				} else {
					depth--
				}
				if depth > 32 {
					return core.InputTruncated
				}
			case string:
				// A literal is already present in the raw input. Check escapes
				// separately, including keys and all occurrences of a name.
				if strings.Contains(raw[start:dec.InputOffset()], `\`) {
					add(v)
				}
			}
			if depth == 0 {
				if strings.Trim(raw[dec.InputOffset():], " \r\n\t") != "" {
					return core.InputInconsistent
				}
				return core.InputReported
			}
		}
	case media == "application/x-www-form-urlencoded":
		state := core.InputReported
		n := 0
		for pair := range strings.SplitSeq(raw, "&") {
			n++
			if n > maxNestedValues {
				return core.InputTruncated
			}
			name, value, _ := strings.Cut(pair, "=")
			for _, s := range []string{name, value} {
				decoded, err := url.QueryUnescape(s)
				if err != nil || !utf8.ValidString(decoded) {
					state = core.InputInconsistent
					continue
				}
				if decoded != s {
					add(decoded)
				}
			}
		}
		return state
	case media == "multipart/form-data":
		boundary := params["boundary"]
		if boundary == "" || len(boundary) > 70 {
			return core.InputInconsistent
		}
		reader := multipart.NewReader(strings.NewReader(raw), boundary)
		state := core.InputReported
		for i := 0; ; i++ {
			p, err := reader.NextRawPart()
			if err == io.EOF {
				return state
			}
			if err != nil {
				return core.InputInconsistent
			}
			if i >= maxParts {
				return core.InputTruncated
			}
			kind, attributes, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
			if err != nil || kind != "form-data" || attributes["name"] == "" {
				return core.InputInconsistent
			}
			add(attributes["name"])
			_, text, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
			odd := !plainLetters(text["charset"])
			switch strings.ToLower(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding"))) {
			case "", "7bit", "8bit", "binary":
			default:
				odd = true
			}
			if odd { // some servers turn this into other text, and we do not
				state = core.InputInconsistent
			}
			if name, isFile := attributes["filename"]; isFile {
				add(name)
				// Do not store uploads or count their bytes as parsed form text.
				if state == core.InputReported {
					state = core.InputUnavailable
				}
				continue
			}
			if odd {
				continue
			}
			data, err := io.ReadAll(p) // bounded by the original field limit
			if err != nil || !utf8.Valid(data) {
				return core.InputInconsistent
			}
			add(string(data))
		}
	case (strings.HasPrefix(media, "text/") || strings.HasSuffix(media, "xml")) && strings.Contains(raw, "\x00"):
		return core.InputInconsistent // two bytes for each letter, without saying so
	}
	return core.InputReported // other media retain the existing raw text check
}

// plainLetters is false for a character set that writes ordinary letters in
// another way, such as UTF-16, UTF-7 or those of large computers.
func plainLetters(charset string) bool {
	charset = strings.ToLower(strings.TrimSpace(charset))
	return charset == "" || slices.ContainsFunc([]string{"utf-8", "utf8", "us-ascii", "ascii", "iso-8859", "latin", "windows-", "cp125", "shift_jis", "shift-jis", "sjis", "x-sjis", "euc-", "gb", "big5", "koi8", "tis-620", "macintosh"},
		func(known string) bool { return strings.HasPrefix(charset, known) })
}

func requestValues(fields map[string]string, media string, extras map[string][]string, state core.InputState) core.InputState {
	remaining := 64
	for _, key := range []string{"body", "request_body", "json_body", "form_data"} {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		typ := media
		if key == "json_body" {
			typ = "application/json"
		}
		if typ == "" {
			continue
		}
		result := bodyValues(raw, typ, func(v string) {
			if v == "" {
				return
			}
			remaining--
			if remaining >= 0 && extras != nil {
				extras[key] = append(extras[key], v)
			}
		})
		if remaining < 0 || result == core.InputTruncated {
			state = core.InputTruncated
		}
		if result != core.InputReported && state == core.InputReported {
			state = result
		}
	}
	return state
}

func (s *Shield) fieldDetections(value, name string, decoded []string) (hits []Detection) {
	defer func() {
		// One step out of a folder is often a slip. This one leads to a known hole.
		for i := range hits {
			if hits[i].Category == "path" && hits[i].Severity < core.SeverityHigh && core.GatewayDetour(value) {
				hits[i].Severity = core.SeverityHigh
			}
		}
	}()
	hits = s.AnalyzeInput(value, name)
	if len(decoded) == 0 {
		return hits
	}
	seen := map[string]int{}
	for i, d := range hits {
		seen[d.PatternName] = i
	}
	for _, v := range decoded {
		for _, d := range s.AnalyzeInput(v, name) {
			if i, ok := seen[d.PatternName]; ok {
				if d.Severity > hits[i].Severity {
					hits[i] = d
				}
				continue
			}
			seen[d.PatternName] = len(hits)
			hits = append(hits, d)
		}
	}
	return hits
}
