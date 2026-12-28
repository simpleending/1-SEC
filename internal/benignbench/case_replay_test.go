package benignbench

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// A test oracle, not a population label. Select expectations from the
// fixture definition before handling events. The first dataset observation
// is a baseline. Each subsequent revision of the same unplanned weather
// series is supposed to warn, even though the fixture itself is harmless.
func expectations(r route, n int, repeat bool) string {
	plan := make([]byte, n)
	for i := range plan {
		switch {
		case r.scope != "flag-rate":
			plan[i] = '-'
		case r.module == "data_poisoning" && repeat && i >= repeatActors:
			plan[i] = 'W'
		default:
			plan[i] = 'Q'
		}
	}
	return string(plan)
}

type caseSummary struct {
	Module, Profile, Scope          string
	Inputs, Receipts                int
	Quiet, UnexpectedFlags          int
	WarningExpected, WarningMissing int
	Unscored, UnscoredFlags         int
}

func summarizeCases(plan, states string) (caseSummary, error) {
	var result caseSummary
	if len(plan) == 0 || len(plan) != len(states) {
		return result, fmt.Errorf("mismatched input counts")
	}
	result.Inputs = len(plan)
	for i := range len(plan) {
		flag := false
		switch states[i] {
		case 'F', 'B':
			flag = true
		case '.', 'I':
		default:
			return caseSummary{}, fmt.Errorf("unknown result at %d", i)
		}
		switch plan[i] {
		case 'Q':
			result.Quiet++
			if flag {
				result.UnexpectedFlags++
			}
		case 'W':
			result.WarningExpected++
			if !flag {
				result.WarningMissing++
			}
		case '-':
			result.Unscored++
			if flag {
				result.UnscoredFlags++
			}
		default:
			return caseSummary{}, fmt.Errorf("unknown expectation at %d", i)
		}
	}
	return result, nil
}

// Use a fresh instance, outside all timers. Check one selected-input receipt
// after each call and reconcile each position with the timed replay.
func verifyCases(t *testing.T, i, n int, repeat bool, expected outcome) {
	t.Helper()
	r := routes[i]
	plan := expectations(r, n, repeat)
	now := time.Now().UTC()
	events := make([]*core.SecurityEvent, n)
	for k := range events {
		events[k] = fixture(r, k, repeat, now)
	}
	l, err := newCaseLedger(r.module, events)
	if err != nil {
		t.Fatal(err)
	}
	m, pipe, stop := localModule(t, i)
	defer stop()
	reporter, ok := m.(core.InputReporter)
	if !ok {
		t.Fatal("no receipt counters")
	}
	pipe.AddHandler(l.receive)
	before := reporter.InputSummary()
	receipts := 0
	for k, e := range events {
		if err := m.HandleEvent(e); err != nil {
			t.Fatalf("%s input %d: %v", r.module, k, err)
		}
		after := reporter.InputSummary()
		if !oneReceipt(before, after) {
			t.Errorf("%s/%s input %d has no unique complete receipt", r.module, expected.Profile, k)
		} else {
			receipts++
		}
		before = after
	}
	stop()
	var got outcome
	if err := l.finish(&got); err != nil {
		t.Fatal(err)
	}
	if receipts != n {
		t.Fatalf("withholding scores for %s/%s: %d of %d complete receipts", r.module, expected.Profile, receipts, n)
	}
	if !sameResults(got, expected) {
		t.Fatal("input outcomes disagree with the timed replay")
	}
	report, err := summarizeCases(plan, got.RecordStates)
	if err != nil {
		t.Fatal(err)
	}
	report.Module, report.Profile, report.Scope, report.Receipts = r.module, expected.Profile, r.scope, receipts
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("CASES", string(data))
	if report.UnexpectedFlags != 0 || report.WarningMissing != 0 {
		t.Errorf("unexpected flags %d, missing expected warnings %d", report.UnexpectedFlags, report.WarningMissing)
	}
	if report.WarningExpected > 0 && got.Types["CRITICAL/data_integrity_violation"] != report.WarningExpected {
		t.Error("unplanned dataset changes did not retain their expected warnings")
	}
}

// Compare profile inputs at a common fictional time. A case index identifies
// one fixture per profile. Identical payloads at that index count once.
// These are distinct test positions, not statistically independent users.
func distinctCases(r route, spread, repeat string) (caseSummary, error) {
	if len(spread) == 0 || len(spread) != len(repeat) {
		return caseSummary{}, fmt.Errorf("two complete profiles required")
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	n := len(spread)
	qa, qb := expectations(r, n, false), expectations(r, n, true)
	plan := make([]byte, 0, n*2)
	states := make([]byte, 0, n*2)
	for i := range n {
		a, b := fixture(r, i, false, now), fixture(r, i, true, now)
		plan = append(plan, qa[i])
		states = append(states, spread[i])
		if reflect.DeepEqual(a, b) {
			if spread[i] != repeat[i] || qa[i] != qb[i] {
				return caseSummary{}, fmt.Errorf("shared case %d differs across profiles", i)
			}
			continue
		}
		plan = append(plan, qb[i])
		states = append(states, repeat[i])
	}
	c, err := summarizeCases(string(plan), string(states))
	if err != nil {
		return caseSummary{}, err
	}
	c.Module, c.Scope, c.Profile = r.module, r.scope, "distinct"
	c.Receipts = c.Inputs
	return c, nil
}
