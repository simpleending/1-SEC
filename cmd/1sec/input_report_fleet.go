package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Labels and the comparison clock belong to the person assembling the
// report. A label does not establish the identity of an engine.
type inputBatch struct {
	Expected  []string       `json:"expected"`
	AsOf      string         `json:"as_of"`
	MaxAge    string         `json:"max_age"`
	Snapshots []labeledInput `json:"snapshots"`

	Previous json.RawMessage `json:"previous,omitempty"`
}

// The first pass only distinguishes a fleet document from a status
// snapshot. Record the presence of the field (even null) without copying
// the entire array. The strict fleet decoder still reads the original bytes.
type snapshotsPresent bool

func (p *snapshotsPresent) UnmarshalJSON([]byte) error {
	*p = true
	return nil
}

func parseInputBatch(data []byte) (inputBatch, error) {
	var b inputBatch
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return b, fmt.Errorf("empty status document")
	}
	if trimmed[0] == '{' {
		// Preserve the ordinary status response without interpreting unrelated
		// metadata. A fleet envelope must have an explicit snapshots array.
		var keys struct {
			Snapshots snapshotsPresent `json:"snapshots"`
		}
		if err := json.Unmarshal(data, &keys); err != nil {
			return b, fmt.Errorf("invalid status object")
		}
		if !keys.Snapshots {
			if len(data) > operatorStatusLimit {
				return b, fmt.Errorf("snapshot exceeds the status size limit")
			}
			b.Snapshots = []labeledInput{{Label: "local", Snapshot: data}}
			return b, nil
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		var frame struct {
			Previous  json.RawMessage `json:"previous"`
			Expected  []string        `json:"expected"`
			AsOf      string          `json:"as_of"`
			MaxAge    string          `json:"max_age"`
			Snapshots json.RawMessage `json:"snapshots"`
		}
		if err := dec.Decode(&frame); err != nil || len(frame.Expected) == 0 || len(frame.Expected) > maxInputEngines {
			return b, fmt.Errorf("fleet report requires 1 to %d expected labels and a snapshots array", maxInputEngines)
		}
		b.Expected, b.AsOf, b.MaxAge = frame.Expected, frame.AsOf, frame.MaxAge
		b.Previous = frame.Previous
		trimmed = frame.Snapshots
	}
	return b.withSnapshots(trimmed)
}

func (b inputBatch) withSnapshots(trimmed []byte) (inputBatch, error) {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return b, fmt.Errorf("expected a status object or an array of labeled snapshots")
	}
	for dec.More() {
		var item labeledInput
		if len(b.Snapshots) >= maxInputEngines || dec.Decode(&item) != nil || len(item.Snapshot) > operatorStatusLimit {
			return b, fmt.Errorf("expected up to %d labeled snapshots of at most %d bytes each", maxInputEngines, operatorStatusLimit)
		}
		b.Snapshots = append(b.Snapshots, item)
	}
	if len(b.Snapshots) == 0 && len(b.Expected) == 0 {
		return b, fmt.Errorf("no snapshots or expected engines")
	}
	return b, nil
}

func (b inputBatch) report(windows inputWindows) (inputReport, error) {
	r := inputReport{
		Scope:   inputReportScope,
		Engines: make([]engineInputs, 0, max(len(b.Expected), len(b.Snapshots))),
	}
	var at time.Time
	var limit time.Duration
	if b.AsOf != "" || b.MaxAge != "" {
		var err error
		at, err = time.Parse(time.RFC3339Nano, b.AsOf)
		if err != nil || at.IsZero() {
			return inputReport{}, fmt.Errorf("supply as_of as a nonzero RFC3339 time with max_age")
		}
		limit, err = time.ParseDuration(b.MaxAge)
		if err != nil || limit < time.Second {
			return inputReport{}, fmt.Errorf("supply max_age of at least 1s with as_of")
		}
		r.AsOf = at.UTC().Format(time.RFC3339Nano)
		r.MaxAge = limit.String()
	}
	roster := map[string]bool{}
	for _, name := range b.Expected {
		key := strings.ToLower(name)
		if !inputLabel.MatchString(name) || roster[key] {
			return inputReport{}, fmt.Errorf("expected labels must be valid and unique")
		}
		roster[key] = true
	}
	seen := map[string]bool{}
	for i, item := range b.Snapshots {
		key := strings.ToLower(item.Label)
		if !inputLabel.MatchString(item.Label) || seen[key] {
			return inputReport{}, fmt.Errorf("entry %d needs a unique short label", i+1)
		}
		seen[key] = true
		if _, _, err := parseStatusResponse(item.Snapshot); err != nil {
			return inputReport{}, fmt.Errorf("entry %d: %w", i+1, err)
		}
		var status monitorStatus
		if json.Unmarshal(item.Snapshot, &status) != nil || len(status.Modules) > maxInputEvidenceModules {
			return inputReport{}, fmt.Errorf("entry %d has an invalid or oversized module roster", i+1)
		}
		s := summarizeInputs(item.Label, status, windows)
		if len(roster) > 0 {
			if roster[key] {
				s.Roster = "expected"
			} else {
				s.Roster = "unlisted"
				r.Unlisted++
			}
		}
		if !at.IsZero() {
			stamp := inputSnapshotTime(status.SnapshotTime)
			if _, ok := inputReceiptAge(at, stamp); !ok {
				s.Freshness = "clock_unknown"
				r.ClockUnknown++
			} else {
				age := at.Sub(stamp)
				s.SnapshotAge = age.String()
				s.Freshness = "within"
				if age > limit {
					s.Freshness = "overdue"
					r.Late++
				}
			}
		}
		r.Engines = append(r.Engines, s)
	}
	if len(roster)+r.Unlisted > maxInputEngines {
		return inputReport{}, fmt.Errorf("combined fleet exceeds %d engines", maxInputEngines)
	}
	for _, name := range b.Expected {
		if seen[strings.ToLower(name)] {
			continue
		}
		s := summarizeInputs(name, monitorStatus{}, windows)
		s.Roster = "expected"
		s.Freshness = "missing"
		r.Missing++
		r.Engines = append(r.Engines, s)
	}
	r.Expected = len(roster)
	r.Received = len(b.Snapshots)
	if b.Previous != nil {
		if err := r.compare(b, windows, at); err != nil {
			return inputReport{}, err
		}
	}
	return r, nil
}
