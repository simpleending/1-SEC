package benignbench

import (
	"fmt"
	"strings"
	"sync"

	"github.com/1sec-project/1sec/internal/core"
)

// IDs are unique inside one fresh module/profile batch. Use the UUID form
// recognized by the product when it retains a derived event's parent. Input
// contents, request keys, revision identities and dataset digests stay fixed.
func caseID(index int) string {
	return fmt.Sprintf("b0010000-0000-4000-8000-%012d", index+1)
}

// Alert arrival order is not evidence of which input produced it. Keep
// callbacks tiny and do the attribution after the handler timer has stopped.
type caseLedger struct {
	module  string
	index   map[string]int
	mu      sync.Mutex
	pending []*core.Alert
}

func newCaseLedger(module string, events []*core.SecurityEvent) (*caseLedger, error) {
	if module == "" || len(events) == 0 {
		return nil, fmt.Errorf("empty fixture batch")
	}
	l := &caseLedger{module: module, index: make(map[string]int, len(events)), pending: make([]*core.Alert, 0, 32)}
	for i, e := range events {
		if e == nil || !e.ObservationOnly || e.ID == "" {
			return nil, fmt.Errorf("invalid fixture at %d", i)
		}
		if _, ok := l.index[e.ID]; ok {
			return nil, fmt.Errorf("repeated input ID at %d", i)
		}
		l.index[e.ID] = i
	}
	return l, nil
}

func (l *caseLedger) receive(a *core.Alert) {
	l.mu.Lock()
	l.pending = append(l.pending, a)
	l.mu.Unlock()
}

func (l *caseLedger) record(a *core.Alert) (int, bool) {
	if a == nil || !a.ObservationOnly || a.Module != l.module || len(a.EventIDs) != 1 || a.EventIDs[0] == "" || a.Severity < core.SeverityInfo || a.Severity > core.SeverityCritical {
		return 0, false
	}
	direct, ok := l.index[a.EventIDs[0]]
	if raw, has := a.Metadata["parent_event_id"]; has {
		parent, valid := raw.(string)
		idx, known := l.index[parent]
		if !valid || !known || (ok && direct != idx) {
			return 0, false
		}
		return idx, true
	}
	return direct, ok
}

const datasetWarning = "CRITICAL/data_integrity_violation"

// Supplemental fixtures have separate expectations and check their own results.
func (l *caseLedger) finish(o *outcome) error {
	return l.finishWithPlan(o, "")
}

// RecordStates is ordered by the original fixture index. Each position is
// one input, regardless of how many times a handler raised an alert.
// '.' no output, 'I' information only, 'F' Low or higher, 'B' both.
func (l *caseLedger) finishWithPlan(o *outcome, plan string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if plan != "" && len(plan) != len(l.index) {
		return fmt.Errorf("expectation count differs from fixture count")
	}
	// Flags alone cannot tie a specific warning type to a position.
	// Verify it here, after timing, while the attribution is still available.
	var warned []bool
	if plan != "" && l.module == "data_poisoning" {
		warned = make([]bool, len(plan))
	}
	states := []byte(strings.Repeat(".", len(l.index)))
	types := map[string]int{}
	flags, notices, alerts := 0, 0, 0
	for i, a := range l.pending {
		idx, ok := l.record(a)
		if !ok {
			return fmt.Errorf("%s output %d cannot be assigned to one observation-only input", l.module, i)
		}
		kind := a.Severity.String() + "/" + a.Type
		if warned != nil && kind == datasetWarning {
			if plan[idx] != 'W' || warned[idx] {
				return fmt.Errorf("misplaced or duplicate integrity warning at input %d", idx)
			}
			warned[idx] = true
		}
		types[kind]++
		if a.Severity == core.SeverityInfo {
			notices++
			switch states[idx] {
			case '.':
				states[idx] = 'I'
			case 'F':
				states[idx] = 'B'
			}
		} else {
			alerts++
			switch states[idx] {
			case '.':
				states[idx] = 'F'
				flags++
			case 'I':
				states[idx] = 'B'
				flags++
			}
		}
	}
	for i, present := range warned {
		if plan[i] == 'W' && !present {
			return fmt.Errorf("missing integrity warning at input %d", i)
		}
	}
	o.RecordStates = string(states)
	o.Types, o.Flagged, o.Notices, o.Alerts = types, flags, notices, alerts
	return nil
}

// A batch total can conceal a missing receipt offset by a later double
// receipt. A second, untimed pass checks the delta for every single input.
func oneReceipt(before, after core.InputSummary) bool {
	return after.Samples > before.Samples && after.Samples-before.Samples == 1 &&
		after.Reported > before.Reported && after.Reported-before.Reported == 1 &&
		after.Last == core.InputReported && before.Missing == after.Missing &&
		before.Truncated == after.Truncated && before.Unavailable == after.Unavailable &&
		before.Stale == after.Stale && before.Inconsistent == after.Inconsistent
}
