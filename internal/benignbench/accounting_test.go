package benignbench

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestCaseAttribution(t *testing.T) {
	const module = "data_poisoning"
	events := []*core.SecurityEvent{
		{ID: caseID(0), ObservationOnly: true},
		{ID: caseID(1), ObservationOnly: true},
		{ID: caseID(2), ObservationOnly: true},
	}
	ledger, err := newCaseLedger(module, events)
	if err != nil {
		t.Fatal(err)
	}
	// The first input's alert arrives after a later input's notice.
	derived := core.NewDerivedEvent(events[2], module, "synthetic", core.SeverityInfo, "")
	ledger.receive(core.NewAlert(derived, "", ""))
	direct := &core.Alert{Module: module, ObservationOnly: true, EventIDs: []string{events[0].ID}, Severity: core.SeverityLow, Type: "synthetic"}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { ledger.receive(direct) })
	}
	wg.Wait()
	ledger.receive(&core.Alert{Module: module, ObservationOnly: true, EventIDs: []string{events[0].ID}, Severity: core.SeverityInfo, Type: "synthetic"})
	o := outcome{}
	if err := ledger.finish(&o); err != nil {
		t.Fatal(err)
	}
	if o.RecordStates != "B.I" || o.Alerts != 16 || o.Flagged != 1 || o.Notices != 2 || o.Types["LOW/synthetic"] != 16 {
		t.Fatal(o)
	}
}

func TestCaseRejectsUnattributed(t *testing.T) {
	a := &core.SecurityEvent{ID: caseID(0), ObservationOnly: true}
	b := &core.SecurityEvent{ID: caseID(1), ObservationOnly: true}
	for _, events := range [][]*core.SecurityEvent{{a, a}, {nil}, {}, {{ID: "", ObservationOnly: true}}, {{ID: a.ID}}} {
		if _, err := newCaseLedger("example", events); err == nil {
			t.Fatal("invalid inputs accepted")
		}
	}
	for _, alert := range []*core.Alert{
		nil,
		{Module: "example", ObservationOnly: true, EventIDs: []string{"unrelated"}},
		{Module: "example", ObservationOnly: true, EventIDs: []string{a.ID, b.ID}},
		{Module: "example", ObservationOnly: true, EventIDs: []string{a.ID}, Metadata: map[string]any{"parent_event_id": b.ID}},
		{Module: "example", ObservationOnly: true, EventIDs: []string{a.ID}, Metadata: map[string]any{"parent_event_id": false}},
		{Module: "example", ObservationOnly: true, EventIDs: []string{a.ID}, Severity: core.Severity(-1)},
		{Module: "other", ObservationOnly: true, EventIDs: []string{a.ID}},
		{Module: "example", EventIDs: []string{a.ID}},
	} {
		l, err := newCaseLedger("example", []*core.SecurityEvent{a, b})
		if err != nil {
			t.Fatal(err)
		}
		l.receive(alert)
		var o outcome
		if l.finish(&o) == nil || o.RecordStates != "" {
			t.Fatalf("invalid evidence scored: %+v", alert)
		}
	}
}

func TestCaseReceipts(t *testing.T) {
	before := core.InputSummary{Samples: 3, Reported: 2, Missing: 1}
	after := core.InputSummary{Samples: 4, Reported: 3, Missing: 1, Last: core.InputReported}
	if !oneReceipt(before, after) {
		t.Fatal("missing valid receipt")
	}
	for _, v := range []core.InputSummary{
		before,
		{Samples: 4, Reported: 2, Missing: 2, Last: core.InputMissing},
		{Samples: 5, Reported: 4, Missing: 1, Last: core.InputReported},
		{Samples: 4, Reported: 3, Missing: 2, Last: core.InputReported},
		{Samples: 4, Reported: 3, Missing: 1, Last: core.InputStale},
		{Samples: 4, Reported: 3, Missing: 1, Truncated: 1, Last: core.InputReported},
	} {
		if oneReceipt(before, v) {
			t.Fatal("accepted inconsistent receipt")
		}
	}
	if oneReceipt(core.InputSummary{Samples: ^uint64(0), Reported: ^uint64(0)}, core.InputSummary{Last: core.InputReported}) {
		t.Fatal("counter wrap")
	}
}

func TestCaseFixtureLinks(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for _, r := range routes {
		event := fixture(r, 17, true, now)
		child := core.NewDerivedEvent(event, r.module, "example", core.SeverityInfo, "")
		if a := core.NewAlert(child, "", ""); a.Metadata["parent_event_id"] != event.ID {
			t.Fatal(r.module, "missing parent")
		}
	}
}

func TestCaseExpectationBoundaries(t *testing.T) {
	var dataset route
	for _, r := range routes {
		if r.module == "data_poisoning" {
			dataset = r
		}
	}
	plan := expectations(dataset, 34, true)
	if len(plan) != 34 || plan[31:] != "QWW" || expectations(dataset, 34, false)[31:] != "QQQ" {
		t.Fatal(plan)
	}
	c, err := summarizeCases("QQWW--", "F.IFBI")
	if err != nil || c.Inputs != 6 || c.Quiet != 2 || c.UnexpectedFlags != 1 || c.WarningExpected != 2 || c.WarningMissing != 1 || c.Unscored != 2 || c.UnscoredFlags != 1 {
		t.Fatal(c, err)
	}
	for _, p := range [][2]string{{"", ""}, {"QQ", "."}, {"X", "."}, {"W", "?"}} {
		if _, err := summarizeCases(p[0], p[1]); err == nil {
			t.Fatal(p)
		}
	}
	a := outcome{Flagged: 1, Alerts: 1, RecordStates: "F."}
	b := a
	b.RecordStates = ".F"
	if sameResults(a, b) {
		t.Fatal("equal totals hid moved flag")
	}
}

func TestCaseUnscoredRoutes(t *testing.T) {
	count := 0
	for _, r := range routes {
		switch r.module {
		case "ransomware", "deepfake_shield", "ai_analysis_engine":
			if expectations(r, 3, false) != "---" {
				t.Fatal(r)
			}
		default:
			if expectations(r, 3, false) != "QQQ" {
				t.Fatal(r)
			}
			count++
		}
	}
	if count != 13 {
		t.Fatal(count)
	}
}

func TestCaseSharedInputsCountOnce(t *testing.T) {
	for _, r := range routes {
		const samples = 34
		spread := strings.Repeat(".", samples)
		repeat := spread
		if r.module == "data_poisoning" {
			repeat = spread[:32] + "FF"
		}
		c, err := distinctCases(r, spread, repeat)
		if err != nil || c.Inputs != 36 || c.Receipts != 36 || c.Inputs != c.Unscored+c.WarningExpected+c.Quiet || c.UnexpectedFlags != 0 || c.WarningMissing != 0 {
			t.Fatal(r, c, err)
		}
		if r.module == "data_poisoning" && (c.WarningExpected != 2 || c.Quiet != 34) {
			t.Fatal(c)
		}
		if _, err := distinctCases(r, spread, "F"+repeat[1:]); err == nil {
			t.Fatal("disagreement hidden in shared prefix")
		}
		if _, err := distinctCases(r, spread, repeat[1:]); err == nil {
			t.Fatal("partially overlapping batches")
		}
	}
}
