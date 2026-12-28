package core

import (
	"maps"
	"net/http"
	"slices"
	"strings"
)

// VisitHTTPHeaders accepts wire lines, decoded JSON and Go header maps.
// Never treat an incomplete header block as evidence that a header is absent.
func VisitHTTPHeaders(raw any, visit func(name, value string)) InputState {
	const maxFields = 512
	count, size := 0, 0
	state := InputMissing
	add := func(name string, rawValue any) bool {
		value, ok := rawValue.(string)
		count++
		size += len(name) + len(value)
		if count > maxFields || size > LongText {
			state = InputTruncated
			return false
		}
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t:\r\n\x00") || strings.ContainsAny(value, "\r\n\x00") {
			state = InputInconsistent
			return true
		}
		if state == InputMissing {
			state = InputReported
		}
		visit(strings.ToLower(name), strings.TrimSpace(value))
		return true
	}
	switch v := raw.(type) {
	case nil:
	case string:
		cut := len(v) > LongText
		if cut {
			// Keep complete lines that fit. A partial tail cannot establish
			// that a response header is absent.
			v = v[:strings.LastIndexByte(v[:LongText], '\n')+1]
		}
		for line := range strings.Lines(v) {
			line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			if line == "" {
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				state = InputInconsistent
				continue
			}
			if !add(name, value) {
				break
			}
		}
		if cut {
			return InputTruncated
		}
	case http.Header:
		return VisitHTTPHeaders(map[string][]string(v), visit)
	case map[string][]string:
		if len(v) > maxFields {
			return InputTruncated
		}
		for _, name := range slices.Sorted(maps.Keys(v)) {
			if len(v[name]) == 0 {
				state = InputInconsistent
			}
			for _, value := range v[name] {
				if !add(name, value) {
					return state
				}
			}
		}
	case map[string]string:
		if len(v) > maxFields {
			return InputTruncated
		}
		for _, name := range slices.Sorted(maps.Keys(v)) {
			if !add(name, v[name]) {
				return state
			}
		}
	case map[string]any:
		if len(v) > maxFields {
			return InputTruncated
		}
		for _, name := range slices.Sorted(maps.Keys(v)) {
			switch values := v[name].(type) {
			case []any:
				if len(values) == 0 {
					state = InputInconsistent
				}
				for _, value := range values {
					if !add(name, value) {
						return state
					}
				}
			case []string:
				if len(values) == 0 {
					state = InputInconsistent
				}
				for _, value := range values {
					if !add(name, value) {
						return state
					}
				}
			default:
				if !add(name, values) {
					return state
				}
			}
		}
	default:
		return InputUnavailable
	}
	return state
}
