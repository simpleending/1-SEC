package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Only a state or timing transition carries prior module detail. Counters can
// reset on restart and snapshot labels do not establish process continuity.
type priorInput struct {
	State  string `json:"state"`
	Timing string `json:"timing"`
}

type engineComparison struct {
	Status           string `json:"status"`
	PreviousSnapshot string `json:"previous_snapshot"`
	PreviousTiming   string `json:"previous_snapshot_timing"`
	Changed          *int   `json:"changed_modules"`
}

type fleetComparison struct {
	NewlyOverdue     int    `json:"newly_overdue_snapshots"`
	BackWithin       int    `json:"snapshots_back_within"`
	PreviousAsOf     string `json:"previous_as_of"`
	PreviousUnlisted int    `json:"previous_unlisted"`
	Compared         int    `json:"compared_engines"`
	NewlyMissing     int    `json:"newly_missing"`
	NowReceived      int    `json:"now_received"`
	StillMissing     int    `json:"still_missing"`
	Unordered        int    `json:"unverified_order"`
	Changed          int    `json:"changed_module_rows"`
}

// Both periods share the current expected roster, snapshot limit and module
// windows. The previous frame cannot supply its own policy or nest comparisons.
func (r *inputReport) compare(b inputBatch, windows inputWindows, at time.Time) error {
	var frame struct {
		AsOf      string          `json:"as_of"`
		Snapshots json.RawMessage `json:"snapshots"`
	}
	dec := json.NewDecoder(bytes.NewReader(b.Previous))
	dec.DisallowUnknownFields()
	if at.IsZero() || dec.Decode(&frame) != nil || frame.Snapshots == nil {
		return fmt.Errorf("comparison requires as_of and max_age plus previous with as_of and snapshots")
	}
	before, err := time.Parse(time.RFC3339Nano, frame.AsOf)
	if err != nil || before.IsZero() || !before.Before(at) {
		return fmt.Errorf("previous as_of must be an RFC3339 time earlier than as_of")
	}
	prev, err := (inputBatch{Expected: b.Expected, MaxAge: b.MaxAge, AsOf: frame.AsOf}).withSnapshots(frame.Snapshots)
	if err != nil {
		return fmt.Errorf("previous: %w", err)
	}
	old, err := prev.report(windows)
	if err != nil {
		return fmt.Errorf("previous: %w", err)
	}
	c := &fleetComparison{PreviousAsOf: old.AsOf, PreviousUnlisted: old.Unlisted}
	earlier := make(map[string]engineInputs, len(old.Engines))
	for _, s := range old.Engines {
		earlier[strings.ToLower(s.Label)] = s
	}
	for i := range r.Engines {
		s := &r.Engines[i]
		if s.Roster == "expected" {
			// Both periods synthesize a missing row for each omitted expected label.
			c.compareEngine(s, earlier[strings.ToLower(s.Label)])
		}
	}
	r.Comparison = c
	return nil
}

func (c *fleetComparison) compareEngine(s *engineInputs, prior engineInputs) {
	p := &engineComparison{PreviousSnapshot: prior.Snapshot, PreviousTiming: prior.Freshness}
	s.Comparison = p
	switch {
	case s.Freshness == "missing" && prior.Freshness == "missing":
		p.Status = "still_missing"
		c.StillMissing++
		return
	case s.Freshness == "missing":
		p.Status = "newly_missing"
		c.NewlyMissing++
		return
	case prior.Freshness == "missing":
		p.Status = "now_received"
		c.NowReceived++
		return
	}
	past, err1 := time.Parse(time.RFC3339Nano, prior.Snapshot)
	now, err2 := time.Parse(time.RFC3339Nano, s.Snapshot)
	switch {
	case prior.Freshness == "clock_unknown" || s.Freshness == "clock_unknown" || err1 != nil || err2 != nil:
		p.Status = "clock_unknown"
	case now.Before(past):
		p.Status = "out_of_order"
	case now.Equal(past):
		p.Status = "same_time"
	default:
		p.Status = "compared"
	}
	// A report reused at a later comparison clock can become overdue.
	// It still supplies no second observation for module comparisons.
	if p.Status == "compared" || p.Status == "same_time" {
		if prior.Freshness == "within" && s.Freshness == "overdue" {
			c.NewlyOverdue++
		} else if prior.Freshness == "overdue" && s.Freshness == "within" {
			c.BackWithin++
		}
	}
	if p.Status != "compared" {
		c.Unordered++
		return
	}
	c.Compared++
	changed := 0
	// summarizeInputs emits the fixed catalog order regardless of wire order.
	for j := range s.Modules {
		m, was := &s.Modules[j], prior.Modules[j]
		if m.State != was.State || m.Timing != was.Timing {
			m.Previous = &priorInput{State: was.State, Timing: was.Timing}
			changed++
		}
	}
	p.Changed = &changed
	c.Changed += changed
}

func (p engineComparison) Description() string {
	switch p.Status {
	case "compared":
		if *p.Changed == 1 {
			return "1 changed module row"
		}
		return fmt.Sprintf("%d changed module rows", *p.Changed)
	case "newly_missing":
		return "Newly missing"
	case "now_received":
		return "Now received"
	case "still_missing":
		return "Still missing"
	case "same_time":
		return "Same snapshot time"
	case "out_of_order":
		return "Snapshot time went backwards"
	default:
		return "Snapshot order unknown"
	}
}
