package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"
)

// JSONContract is a positive allowlist for a small JSON command or webhook.
// All fields are required, each exactly once, with an exact string from the
// corresponding nonempty list. Other fields, objects and arrays are rejected.
// This does not authenticate a caller. Place it inside an authenticated route.
type JSONContract struct {
	MaxBytes int64
	Fields   map[string][]string
}

// RequireJSON copies the contract at registration. Rejected requests never
// reach next. Accepted bodies retain their original bytes, including whitespace.
// Use only on a route where the JSON object is the entire operation input.
func RequireJSON(contract JSONContract, next http.Handler) (http.Handler, error) {
	handlerFunc, isFunc := next.(http.HandlerFunc)
	if next == nil || (isFunc && handlerFunc == nil) || contract.MaxBytes < 1 || contract.MaxBytes > 256<<10 || len(contract.Fields) == 0 || len(contract.Fields) > 64 {
		return nil, errors.New("JSON guard requires a handler, 1–64 fields and a 1–262144 byte limit")
	}
	fields := make(map[string]map[string]struct{}, len(contract.Fields))
	for name, values := range contract.Fields {
		if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, utf8.RuneError) || len(values) == 0 {
			return nil, errors.New("each JSON field requires a name and permitted values")
		}
		for k := range fields {
			if strings.EqualFold(name, k) {
				return nil, errors.New("ambiguous JSON field names")
			}
		}
		set := make(map[string]struct{}, len(values))
		for _, value := range values {
			if value == "" || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
				return nil, errors.New("invalid permitted JSON value")
			}
			set[value] = struct{}{}
		}
		fields[name] = set
	}
	limit := contract.MaxBytes
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reject := func(code int) {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, http.StatusText(code), code)
		}
		if r.Context().Err() != nil || r.Body == nil || r.URL == nil || r.URL.RawQuery != "" || len(r.Trailer) != 0 {
			reject(http.StatusBadRequest)
			return
		}
		if !plainJSON(r.Header) {
			reject(http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength > limit {
			reject(http.StatusRequestEntityTooLarge)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			var large *http.MaxBytesError
			if errors.As(err, &large) {
				reject(http.StatusRequestEntityTooLarge)
			} else {
				reject(http.StatusBadRequest)
			}
			return
		}
		if len(r.Trailer) != 0 || (r.ContentLength >= 0 && r.ContentLength != int64(len(body))) || !utf8.Valid(body) || !json.Valid(body) {
			reject(http.StatusBadRequest)
			return
		}
		if !matchesObject(body, fields) {
			reject(http.StatusForbidden)
			return
		}
		if r.Context().Err() != nil {
			reject(http.StatusBadRequest)
			return
		}
		// The HTTP server owns the original body and closes it on return.
		// Replay only the bounded bytes that just passed the policy.
		copy := r.WithContext(r.Context())
		open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		copy.GetBody = open
		copy.Body, _ = open()
		next.ServeHTTP(w, copy)
	}), nil
}

func plainJSON(h http.Header) bool {
	types := h.Values("Content-Type")
	if len(types) != 1 || len(h.Values("Content-Encoding")) != 0 {
		return false
	}
	media, params, err := mime.ParseMediaType(types[0])
	return err == nil && media == "application/json" && (len(params) == 0 || len(params) == 1 && strings.EqualFold(params["charset"], "utf-8"))
}

func matchesObject(body []byte, fields map[string]map[string]struct{}) bool {
	// json.Valid checked the whole document, including the final delimiter.
	// Reading tokens rather than a map preserves repeated field names.
	d := json.NewDecoder(bytes.NewReader(body))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || fields[name] == nil {
			return false
		}
		seen[name] = true
		tok, err = d.Token()
		text, ok := tok.(string)
		if err != nil || !ok {
			return false
		}
		if _, ok = fields[name][text]; !ok {
			return false
		}
	}
	return len(seen) == len(fields)
}
