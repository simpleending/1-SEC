// Command report checks a saved full benign benchmark. It never starts the
// benchmark, imports engine code or needs access to a running instance.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	packageName = "github.com/1sec-project/1sec/internal/benignbench"
	testName    = "TestBenignBaseline"
	rounds      = 5
	shared      = 32
	maxFile     = 16 << 20
	maxLine     = 64 << 10
)

type run struct {
	digest string
	trials map[slot]measurement
	cases  map[series]counts
}

type series struct{ Module, Profile string }

type slot struct {
	series
	Round int
}

type measurement struct {
	Module, Profile, Scope, Event, Label, RecordStates     string
	Round, Samples, Reported, Flagged, Alerts, Notices     int
	Types                                                  map[string]int
	ClockNS, WallNS, MedianNS, P95NS, P99NS, Bytes, Allocs int64
}

type replay struct {
	Module, Profile, Scope string
	counts
}

// Decode event fields as we check names. Output can be the longest
// string in the file, so avoid copying it into a second JSON object.
func (e *testEvent) field(d *json.Decoder, name string) bool {
	v, err := d.Token()
	if err != nil {
		return false
	}
	if name == "Elapsed" {
		seconds, ok := v.(float64)
		return ok && seconds >= 0
	}
	text, ok := v.(string)
	if !ok {
		return false
	}
	switch name {
	case "Action":
		e.Action = text
	case "Test":
		e.Test = text
	case "Package":
		e.Package = text
	case "Output":
		e.Output = text
	case "Time": // Optional test2json metadata, never used as a benchmark sample.
	case "FailedBuild":
		return text == ""
	default:
		return false
	}
	return true
}

// Reuse the two fixed field lists for every record in the file.
var (
	measurementFields = strings.Fields("Module Event Label Scope Profile RecordStates Round Samples Reported Flagged Notices Alerts Types ClockNS WallNS MedianNS P95NS P99NS Bytes Allocs")
	replayFields      = strings.Fields("Module Profile Scope Inputs Receipts Quiet UnexpectedFlags WarningExpected WarningMissing Unscored UnscoredFlags")
)

// Reject duplicate or missing fields, including absent zeroes. Test events
// have optional fields. The two benchmark record shapes are fixed.
func object(raw []byte, required []string, dst any) error {
	bad := errors.New("invalid or incomplete JSON object")
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return bad
	}
	seen := make(map[string]bool, len(required))
	event, _ := dst.(*testEvent)
	var v json.RawMessage
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok || seen[name] {
			return bad
		}
		seen[name] = true
		if event != nil {
			if !event.field(d, name) {
				return bad
			}
			continue
		}
		if d.Decode(&v) != nil || bytes.Equal(v, []byte("null")) {
			return bad
		}
		if name == "Types" && len(required) != 0 {
			if err := object(v, nil, new(map[string]int)); err != nil {
				return bad
			}
		}
	}
	if event != nil {
		if end, err := d.Token(); err != nil || end != json.Delim('}') || len(bytes.Trim(raw[d.InputOffset():], " \t\r\n")) != 0 {
			return bad
		}
		return nil
	}
	if len(required) != 0 {
		if len(required) != len(seen) {
			return bad
		}
		for _, k := range required {
			if !seen[k] {
				return bad
			}
		}
	}
	if json.Unmarshal(raw, dst) != nil {
		return bad
	}
	return nil
}

type testEvent struct{ Action, Package, Test, Output string }

func readRun(src io.Reader) (*run, error) {
	r := &run{
		trials: make(map[slot]measurement, len(catalog)*2*rounds),
		cases:  make(map[series]counts, len(catalog)*3),
	}
	hash := sha256.New()
	limit := &io.LimitedReader{R: src, N: maxFile + 1}
	s := bufio.NewScanner(io.TeeReader(limit, hash))
	s.Buffer(make([]byte, 4096), maxLine)
	running, passed := map[string]bool{}, map[string]bool{}
	// test2json can split even a single MEASURE line across output events.
	pending := map[string]string{}
	started, done := false, false
	for n := 1; s.Scan(); n++ {
		var e testEvent
		if done || !utf8.Valid(s.Bytes()) || object(s.Bytes(), nil, &e) != nil || e.Package != packageName ||
			!started && e.Action != "start" {
			return nil, fmt.Errorf("line %d: expected one complete benchmark package", n)
		}
		switch e.Action {
		case "start":
			if started || e.Test != "" {
				return nil, fmt.Errorf("line %d: duplicate or invalid start", n)
			}
			started = true
		case "run":
			if e.Test == "" || running[e.Test] || passed[e.Test] {
				return nil, fmt.Errorf("line %d: duplicate or missing test", n)
			}
			if strings.HasPrefix(e.Test, testName+"/") && !running[testName] {
				return nil, fmt.Errorf("line %d: timing outside the baseline test", n)
			}
			running[e.Test] = true
		case "output":
			if e.Test != "" && !running[e.Test] {
				return nil, fmt.Errorf("line %d: output outside a running test", n)
			}
			if !strings.HasPrefix(e.Test, testName+"/") {
				continue
			}
			buf := pending[e.Test] + e.Output
			for {
				line, rest, complete := strings.Cut(buf, "\n")
				if len(line) > maxLine {
					return nil, fmt.Errorf("line %d: oversized benchmark record", n)
				}
				if !complete {
					pending[e.Test] = line
					break
				}
				if err := r.record(e.Test, strings.TrimSuffix(line, "\r")); err != nil {
					return nil, fmt.Errorf("line %d: %w", n, err)
				}
				buf = rest
			}
		case "pass":
			if e.Test == "" {
				if len(running) != 0 || !passed[testName] {
					return nil, errors.New("incomplete baseline test")
				}
				done = true
			} else {
				if e.Test == testName {
					for child := range running {
						if strings.HasPrefix(child, testName+"/") {
							return nil, fmt.Errorf("line %d: unfinished baseline subtest", n)
						}
					}
				}
				if !running[e.Test] || pending[e.Test] != "" {
					return nil, fmt.Errorf("line %d: incomplete test output", n)
				}
				delete(running, e.Test)
				passed[e.Test] = true
			}
		default:
			return nil, fmt.Errorf("line %d: failed, skipped or unsupported test event", n)
		}
	}
	if s.Err() != nil || limit.N == 0 || !done {
		return nil, errors.New("missing final package pass, unreadable or oversized input")
	}
	r.digest = fmt.Sprintf("%x", hash.Sum(nil))
	return r, nil
}

func (r *run) record(test, line string) error {
	kind, body, _ := strings.Cut(line, " ")
	switch kind {
	case "MEASURE":
		var m measurement
		if err := object([]byte(body), measurementFields, &m); err != nil {
			return err
		}
		key := slot{series{m.Module, m.Profile}, m.Round}
		_, exists := r.trials[key]
		if exists || m.Round < 0 || m.Round >= rounds || test != fmt.Sprintf("%s/%s-%d", testName, m.Module, m.Round) {
			return errors.New("duplicate or misplaced timing round")
		}
		r.trials[key] = m
	case "CASES", "DISTINCT":
		var v replay
		if err := object([]byte(body), replayFields, &v); err != nil {
			return err
		}
		key := series{v.Module, v.Profile}
		_, exists := r.cases[key]
		if exists || (kind == "DISTINCT") != (v.Profile == "distinct") || test != fmt.Sprintf("%s/%s-%d", testName, v.Module, rounds-1) || v.Scope != scope(v.Module) {
			return errors.New("duplicate or misplaced replay result")
		}
		r.cases[key] = v.counts
	}
	return nil
}
