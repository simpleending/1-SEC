package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// A receipt deadline is a local display preference. A receipt with missing
// fields can be timely, and a useful report from a quiet source can be old.
type inputWindows map[string]time.Duration

func (w inputWindows) add(arg string) error {
	name, value, ok := strings.Cut(arg, "=")
	d, err := time.ParseDuration(value)
	if !ok || !builtinModuleNames()[name] || err != nil || d < time.Second {
		return fmt.Errorf("use a built-in module ID and a duration of at least 1s, e.g. api_fortress=5m")
	}
	if _, exists := w[name]; exists {
		return fmt.Errorf("only one receipt window per module")
	}
	w[name] = d
	return nil
}

type inputRow struct {
	Module    string          `json:"module"`
	State     string          `json:"state"`
	Age       string          `json:"age,omitempty"`
	Limit     string          `json:"limit,omitempty"`
	Timing    string          `json:"timing"`
	Samples   *uint64         `json:"samples"`
	Gaps      *uint64         `json:"gaps"`
	GapCounts *inputGapCounts `json:"gap_counts"`
	Advice    string          `json:"advice,omitempty"`

	Previous *priorInput `json:"previous,omitempty"`
}

type engineInputs struct {
	Roster      string     `json:"roster"`
	Freshness   string     `json:"snapshot_timing"`
	SnapshotAge string     `json:"snapshot_age,omitempty"`
	Label       string     `json:"label"`
	Snapshot    string     `json:"snapshot"`
	Expected    int        `json:"expected"`
	Sampled     int        `json:"sampled"`
	WithGaps    int        `json:"with_gaps"`
	Empty       int        `json:"empty"`
	Off         int        `json:"off"`
	Unmeasured  int        `json:"unmeasured"`
	Overdue     int        `json:"overdue"`
	Unknown     int        `json:"timing_unknown"`
	Other       int        `json:"other_entries"`
	Modules     []inputRow `json:"modules"`

	Comparison *engineComparison `json:"comparison,omitempty"`
}

type inputReport struct {
	Expected     int            `json:"expected_engines"`
	Received     int            `json:"received"`
	Missing      int            `json:"missing"`
	Late         int            `json:"overdue_snapshots"`
	ClockUnknown int            `json:"clock_unknown"`
	Unlisted     int            `json:"unlisted"`
	AsOf         string         `json:"as_of,omitempty"`
	MaxAge       string         `json:"max_age,omitempty"`
	Scope        string         `json:"scope"`
	Engines      []engineInputs `json:"engines"`

	Comparison *fleetComparison `json:"comparison,omitempty"`
}

const inputReportScope = "Selected inputs since module start. Ages are fixed at each engine snapshot. Timing measures receipt only. Execution and protection remain unverified."

func summarizeInputs(label string, s monitorStatus, windows inputWindows) engineInputs {
	at := inputSnapshotTime(s.SnapshotTime)
	out := engineInputs{
		Label: label, Snapshot: "unknown", Roster: "unset", Freshness: "unset",
		Modules: make([]inputRow, 0, len(allModules)),
	}
	if !at.IsZero() {
		out.Snapshot = at.Format(time.RFC3339Nano)
	}
	index := make(map[string]int, len(allModules))
	var counts map[string]int
	if len(s.Modules) <= maxInputEvidenceModules {
		_, counts = inputModuleLabels(s)
		known := builtinModuleNames()
		for i, m := range s.Modules {
			if known[m.Name] {
				index[m.Name] = i
			} else {
				out.Other++
			}
		}
	}
	for _, m := range allModules {
		row := inputRow{Module: m.Name, Timing: "unset"}
		limit, expected := windows[m.Name]
		if expected {
			row.Limit = limit.String()
			row.Timing = "unknown"
			out.Expected++
		}
		i, present := index[m.Name]
		switch {
		case s.Modules == nil || counts == nil:
			row.State = "unknown"
		case counts[m.Name] > 1:
			row.State = "ambiguous"
		case !present:
			row.State = "absent"
		case s.Modules[i].Enabled == nil:
			row.State = "unknown"
		case !*s.Modules[i].Enabled:
			row.State = "off"
		default:
			row.observe(s.Modules[i].Input, at, limit)
		}
		switch row.Timing {
		case "overdue":
			out.Overdue++
		case "unknown":
			out.Unknown++
		}
		switch {
		case row.State == "off":
			out.Off++
			if expected {
				row.Advice = "Check whether the module should be enabled on this engine."
			}
		case row.State == "empty":
			out.Empty++
			row.Advice = inputAdvice[m.Name]
		case row.Samples == nil:
			out.Unmeasured++
			row.Advice = "Check the engine roster and input summary before judging receipt age."
		default:
			out.Sampled++
			if *row.Gaps > 0 {
				out.WithGaps++
			}
			if *row.Gaps > 0 || row.attention() {
				row.Advice = inputAdvice[m.Name]
			}
		}
		out.Modules = append(out.Modules, row)
	}
	return out
}

func (row *inputRow) observe(raw json.RawMessage, at time.Time, limit time.Duration) {
	row.State = "unknown"
	var v monitorInputs
	if json.Unmarshal(raw, &v) != nil || !v.valid() {
		return
	}
	if *v.Samples == 0 {
		row.State = "empty"
		row.Samples = v.Samples
		return
	}
	if !at.IsZero() && v.LastReceipt.After(at) {
		return
	}
	row.State = string(v.Last)
	gaps := *v.Samples - *v.Reported
	row.Samples = v.Samples
	row.Gaps = &gaps
	row.GapCounts = v.gapCounts()
	if _, ok := inputReceiptAge(at, *v.LastReceipt); !ok {
		return
	}
	// Compare before rounding. One nanosecond past a configured limit is late.
	age := at.Sub(*v.LastReceipt)
	row.Age = age.String()
	if limit > 0 {
		row.Timing = "within"
		if age > limit {
			row.Timing = "overdue"
		}
	}
}

const maxInputEngines = 32

var inputLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$`)

type labeledInput struct {
	Label    string          `json:"label"`
	Snapshot json.RawMessage `json:"snapshot"`
}

// Only the explicitly selected fields above leave this reader. Status files
// can contain operator data unrelated to the report.
func readInputReport(src io.Reader, windows inputWindows) (inputReport, error) {
	const maxBytes = maxInputEngines * (operatorStatusLimit + 1024)
	data, err := io.ReadAll(io.LimitReader(src, maxBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxBytes || !utf8.Valid(data) {
		return inputReport{}, fmt.Errorf("expected a bounded UTF-8 status snapshot or labeled array")
	}
	batch, err := parseInputBatch(data)
	if err != nil {
		return inputReport{}, err
	}
	if !unambiguousInputs(data) {
		return inputReport{}, fmt.Errorf("expected a single JSON document without duplicate keys")
	}
	return batch.report(windows)
}

// Match encoding/json's case-insensitive struct field lookup, including
// Unicode characters which fold to ASCII (for example the Kelvin sign).
func inputFieldFold(r rune) rune {
	if r < utf8.RuneSelf {
		if 'a' <= r && r <= 'z' {
			return r - ('a' - 'A')
		}
		return r
	}
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}

// json.Valid handles the grammar, including balanced containers and strings.
// A second pass visits only object keys. Decoder.Token materializes every
// scalar in every snapshot even though ordinary values need no comparison.
func unambiguousInputs(data []byte) bool {
	if !json.Valid(data) {
		return false
	}
	// Repeated field names dominate saved snapshots. Reuse only short
	// spellings in this document. Each object still has its own seen set.
	folded := make(map[string]string)
	var seen [48]map[string]bool
	depth := 0
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '[', '{':
			if depth == len(seen) {
				return false
			}
			if data[i] == '{' {
				clear(seen[depth])
			}
			depth++
		case ']', '}':
			depth--
		case '"':
			// A string followed by a colon in valid JSON is an object key.
			start := i
			escaped := false
			i++
			for data[i] != '"' {
				if data[i] == '\\' {
					escaped = true
					i++
				}
				i++
			}
			if depth == 0 {
				continue
			}
			rest := bytes.TrimLeft(data[i+1:], " \t\n\r")
			if len(rest) == 0 || rest[0] != ':' {
				continue
			}
			var key string
			if escaped {
				if json.Unmarshal(data[start:i+1], &key) != nil {
					return false
				}
				key = strings.Map(inputFieldFold, key)
			} else {
				raw := data[start+1 : i]
				var ok bool
				key, ok = folded[string(raw)]
				if !ok {
					name := string(raw)
					key = strings.Map(inputFieldFold, name)
					if len(folded) < 64 && len(name) <= 64 {
						folded[name] = key
					}
				}
			}
			keys := seen[depth-1]
			if keys == nil {
				keys = map[string]bool{}
				seen[depth-1] = keys
			}
			if keys[key] {
				return false
			}
			keys[key] = true
		}
	}
	return true
}
