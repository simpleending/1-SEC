package benignbench

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The two batches have identical flags and type totals. The second one
// moves a required warning onto a case that already received it.
func TestWarningAttribution(t *testing.T) {
	const n = 1024
	r := route{module: "data_poisoning", scope: "flag-rate"}
	plan := expectations(r, n, true)
	events := make([]*core.SecurityEvent, n)
	for i := range events {
		events[i] = &core.SecurityEvent{ObservationOnly: true, ID: caseID(i)}
	}
	batch := func(duplicate bool) *caseLedger {
		l, err := newCaseLedger(r.module, events)
		if err != nil {
			t.Fatal(err)
		}
		add := func(i int, typ string, s core.Severity) {
			l.receive(&core.Alert{ObservationOnly: true, Module: r.module, EventIDs: []string{events[i].ID}, Severity: s, Type: typ})
		}
		add(n-1, "other", core.SeverityLow)
		add(n-1, "note", core.SeverityInfo)
		for i := n - 1; i >= repeatActors; i-- {
			idx := i
			if duplicate && i == n-1 {
				idx = repeatActors
			}
			add(idx, "data_integrity_violation", core.SeverityCritical)
		}
		return l
	}
	var good, ambiguous outcome
	if err := batch(false).finishWithPlan(&good, plan); err != nil {
		t.Fatal(err)
	}
	moved := batch(true)
	if err := moved.finish(&ambiguous); err != nil || !sameResults(good, ambiguous) {
		t.Fatalf("expected identical coarse evidence: %v", err)
	}
	c, err := summarizeCases(plan, ambiguous.RecordStates)
	if err != nil || c.WarningMissing != 0 || c.UnexpectedFlags != 0 || c.WarningExpected != 992 || ambiguous.Types[datasetWarning] != 992 {
		t.Fatalf("aggregate control: %v %+v", err, c)
	}
	var out outcome
	if err := moved.finishWithPlan(&out, plan); err == nil || out.RecordStates != "" || out.Types != nil {
		t.Fatalf("duplicate offset a missing warning: %v", err)
	}
}

func TestWarningAttributionBoundaries(t *testing.T) {
	const module = "data_poisoning"
	first := &core.SecurityEvent{ObservationOnly: true, ID: caseID(0)}
	last := &core.SecurityEvent{ObservationOnly: true, ID: caseID(1)}
	for _, tc := range []struct {
		name, plan, typ string
		level           core.Severity
		pass            bool
	}{
		{"derived", "QW", "data_integrity_violation", core.SeverityCritical, true},
		{"severity", "QW", "data_integrity_violation", core.SeverityLow, false},
		{"notice", "QW", "data_integrity_violation", core.SeverityInfo, false},
		{"type", "QW", "other", core.SeverityCritical, false},
		{"misplaced", "WQ", "data_integrity_violation", core.SeverityCritical, false},
		{"wrong length", "W", "data_integrity_violation", core.SeverityCritical, false},
		{"quiet", "QQ", "note", core.SeverityInfo, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := newCaseLedger(module, []*core.SecurityEvent{first, last})
			if err != nil {
				t.Fatal(err)
			}
			l.receive(&core.Alert{ObservationOnly: true, Module: module, EventIDs: []string{"derived"}, Metadata: map[string]any{"parent_event_id": last.ID}, Severity: tc.level, Type: tc.typ})
			var got outcome
			err = l.finishWithPlan(&got, tc.plan)
			if (err == nil) != tc.pass || (!tc.pass && got.RecordStates != "") {
				t.Fatalf("unexpected score: %v %+v", err, got)
			}
		})
	}
}
