// Package runtimeexport classifies one explicitly minimized, already-supplied
// runtime export. It does not read files or sockets, enroll a source, emit an
// engine event, or infer that a host was observed. No raw event is retained.
package runtimeexport

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxRecordBytes = 2048

// Profile versions belong to our minimized projection, not an upstream binary
// release. The caller (never the input bytes) selects the profile. Zero is off.
type Profile string

const (
	FalcoV1    Profile = "falco-syscall-min/v1"
	TetragonV1 Profile = "tetragon-lifecycle-min/v1"
)

type State string

const (
	Disabled           State = "disabled"
	UnsupportedProfile State = "unsupported_profile"
	Missing            State = "missing_record"
	TooLarge           State = "record_too_large"
	Invalid            State = "invalid_projection"
	UnsupportedEvent   State = "unsupported_event"
	Accepted           State = "parsed_export"
)

// Result is a classification of supplied bytes only. ObservedAt is supplied,
// not a receipt, wall-clock observation, freshness guarantee, or stable identity.
type Result struct {
	Profile          Profile    `json:"profile,omitempty"`
	State            State      `json:"state"`
	EventKind        string     `json:"event_kind,omitempty"`
	ObservedAt       *time.Time `json:"supplied_observed_at,omitempty"`
	UpstreamPriority string     `json:"upstream_priority,omitempty"`
}

// Use an explicit grammar: time.Parse accepts certain non-RFC3339 extensions
// (e.g. a time zone beginning +24:). Do not silently repair a supplied clock.
var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func Parse(profile Profile, data []byte) Result {
	switch profile {
	case "":
		return Result{State: Disabled}
	case FalcoV1, TetragonV1:
	default:
		return Result{State: UnsupportedProfile} // Never echo a profile supplied by mistake.
	}
	bad := Result{Profile: profile, State: Invalid}
	if len(data) > MaxRecordBytes {
		return Result{Profile: profile, State: TooLarge}
	}
	data = bytes.Trim(data, " \t\r\n")
	if len(data) == 0 {
		return Result{Profile: profile, State: Missing}
	}
	if !utf8.Valid(data) {
		return bad
	}

	d := json.NewDecoder(bytes.NewReader(data))
	if !delim(d, '{') {
		return bad
	}
	seen := make(map[string]bool, 3)
	var stamp, source, priority, kind string
	for d.More() {
		tok, e := d.Token()
		k, ok := tok.(string)
		if e != nil || !ok || seen[k] {
			return bad
		}
		seen[k] = true
		switch {
		case k == "time":
			stamp, ok = scalarString(d)
		case profile == FalcoV1 && k == "source":
			source, ok = scalarString(d)
		case profile == FalcoV1 && k == "priority":
			priority, ok = scalarString(d)
		case profile == TetragonV1 && (k == "process_exec" || k == "process_exit" || k == "process_kprobe"):
			if kind != "" || !delim(d, '{') || !delim(d, '}') {
				return bad
			}
			kind = k
		default:
			return bad
		}
		if !ok {
			return bad
		}
	}
	if !delim(d, '}') {
		return bad
	}
	if _, e := d.Token(); e != io.EOF {
		return bad
	}
	if !timestamp.MatchString(stamp) {
		return bad
	}
	when, e := time.Parse(time.RFC3339Nano, stamp)
	if e != nil {
		return bad
	}
	when = when.UTC()
	if when.Year() < 1 || when.Year() > 9999 {
		return bad
	}
	if profile == FalcoV1 {
		if !seen["priority"] || source == "" {
			return bad
		}
		priority = strings.ToLower(priority)
		switch priority {
		case "emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug":
		default:
			return bad
		}
		if source != "syscall" {
			return Result{Profile: profile, State: UnsupportedEvent}
		}
		kind = "rule_match"
	} else {
		switch kind {
		case "process_exec":
			kind = "process_started"
		case "process_exit":
			kind = "process_exited"
		case "process_kprobe":
			return Result{Profile: profile, State: UnsupportedEvent}
		default:
			return bad
		}
	}
	return Result{Profile: profile, State: Accepted, EventKind: kind, ObservedAt: &when, UpstreamPriority: priority}
}

func delim(d *json.Decoder, want json.Delim) bool {
	tok, e := d.Token()
	return e == nil && tok == want
}
func scalarString(d *json.Decoder) (string, bool) {
	tok, e := d.Token()
	s, ok := tok.(string)
	return s, e == nil && ok
}
