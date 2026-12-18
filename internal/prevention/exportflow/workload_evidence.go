package exportflow

import "time"

type workloadAction struct {
	binding    Binding
	subject    trialIdentity
	decision   string
	execution  string
	signalAt   time.Time
	finishedAt time.Time
	expected   map[ID]int64 // snapshot of exact, controlled grants
}

type trialStreamWitness struct {
	grant    ID
	terminal bool // exact receiver ended or the reserved stream never opened
	before   *int64
	after    *int64 // proven post-action delivery, not writer totals or an undated buffer
}

// This is a private trusted observer result. It is not an API/transport shape.
type workloadWitness struct {
	binding           Binding
	subject           trialIdentity
	at                time.Time
	streams           []trialStreamWitness
	freshRefused      bool
	resumeRefused     bool
	newProtectedBytes *int64
}

type workloadOutcome struct {
	Binding
	Decision             string `json:"decision"`
	Execution            string `json:"execution"`
	Effect               string `json:"effect"`
	ProtectedBytesBefore *int64 `json:"protected_bytes_before"`
	ProtectedBytesAfter  *int64 `json:"protected_bytes_after"`
	SignalToEvidenceUS   *int64 `json:"signal_to_evidence_us"`
}

func (a workloadAction) evaluate(w *workloadWitness) workloadOutcome {
	o := workloadOutcome{Binding: a.binding, Decision: a.decision, Execution: a.execution, Effect: "unverified"}
	if a.decision != "contain_generation" || w == nil || w.subject != a.subject ||
		!a.binding.acceptsReadback(w.binding, a.signalAt, a.finishedAt, w.at) || len(w.streams) > len(a.expected) {
		return o
	}
	seen := make(map[ID]struct{}, len(w.streams))
	complete := len(w.streams) == len(a.expected)
	ends, beforeKnown := complete, complete
	afterKnown := complete && w.newProtectedBytes != nil
	var before, after int64
	if w.newProtectedBytes != nil {
		n := *w.newProtectedBytes
		if n < 0 || n > maxBytes {
			return o
		}
		after = n
	}
	for _, s := range w.streams {
		limit, known := a.expected[s.grant]
		if _, repeat := seen[s.grant]; !known || repeat {
			return o
		}
		seen[s.grant] = struct{}{}
		ends = ends && s.terminal
		if s.before == nil {
			beforeKnown = false
		} else if n := *s.before; n < 0 || n > limit {
			return o
		} else {
			before += n
		}
		if s.after == nil {
			afterKnown = false
		} else if n := *s.after; n < 0 || n > limit || (s.before != nil && n > limit-*s.before) {
			return o
		} else {
			if n == 0 && !s.terminal {
				// Silence so far is not a verified zero without receiver EOF.
				afterKnown = false
			}
			after += n
		}
	}
	if beforeKnown {
		o.ProtectedBytesBefore = &before
	}
	if afterKnown {
		o.ProtectedBytesAfter = &after
	}
	switch {
	case after > 0:
		o.Effect = "failed"
	case ends && afterKnown && w.freshRefused && w.resumeRefused:
		o.Effect = "workload_contained"
	default:
		return o
	}
	us := w.at.Sub(a.signalAt).Microseconds()
	o.SignalToEvidenceUS = &us
	return o
}
