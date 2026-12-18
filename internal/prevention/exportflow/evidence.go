package exportflow

import "time"

type Binding struct {
	InstanceID ID `json:"instance_id"`
	GrantID    ID `json:"grant_id"`
	AlertID    ID `json:"alert_id"`
	ActionID   ID `json:"action_id"`
}

// acceptsReadback checks this exact scope and the action's causal boundary.
// A local return or any receiver observation made before completion is not
// proof of that action's effect.
func (b Binding) acceptsReadback(observed Binding, signalAt, finishedAt, observedAt time.Time) bool {
	return b.InstanceID != (ID{}) && b.GrantID != (ID{}) && b.AlertID != (ID{}) && b.ActionID != (ID{}) &&
		observed == b && !signalAt.IsZero() && !finishedAt.IsZero() && !finishedAt.Before(signalAt) &&
		!observedAt.Before(finishedAt) && !observedAt.After(time.Now())
}

type proofKind uint8

const (
	proofNone proofKind = iota
	proofBefore
	proofCut
	proofDelivered
	proofUnknown
)

type Action struct {
	binding    Binding
	decision   string
	execution  string
	kind       proofKind
	expected   int64
	signalAt   time.Time
	finishedAt time.Time
}

func (f *Flow) action(t time.Time, decision, execution string, kind proofKind) Action {
	return Action{
		binding:  Binding{InstanceID: f.target.InstanceID, GrantID: f.target.GrantID, AlertID: newID(), ActionID: newID()},
		decision: decision, execution: execution, kind: kind, expected: f.expected,
		signalAt: t, finishedAt: time.Now(),
	}
}

func (a Action) Binding() Binding { return a.binding }

type ReceiptState uint8

const (
	NoStream ReceiptState = iota + 1
	ReceiverEnded
	PostActionDelivery
)

// Receipt is a trusted, in-process receiver witness passed out of band. It is
// not a wire format and must never be formed from an uploader's self-report,
// TCP write result or unrelated receiver totals.
type Receipt struct {
	Binding        Binding
	ObservedAt     time.Time
	State          ReceiptState
	ProtectedBytes *int64
	ResumeRefused  bool
}

type Outcome struct {
	Binding
	Decision           string `json:"decision"`
	Execution          string `json:"execution"`
	Effect             string `json:"effect"`
	ProtectedBytes     *int64 `json:"protected_bytes"`
	SignalToEvidenceUS *int64 `json:"signal_to_evidence_us"`
}

// Evaluate describes the evidence. It cannot execute an action, join a
// different receipt, or turn unknown byte counts into zero.
func (a Action) Evaluate(r *Receipt) Outcome {
	o := Outcome{Binding: a.binding, Decision: a.decision, Execution: a.execution, Effect: "not_requested"}
	if a.kind == proofNone {
		return o
	}
	o.Effect = "unverified"
	if r == nil || !a.binding.acceptsReadback(r.Binding, a.signalAt, a.finishedAt, r.ObservedAt) ||
		r.State < NoStream || r.State > PostActionDelivery {
		return o
	}
	if r.ProtectedBytes != nil {
		n := *r.ProtectedBytes
		if n < 0 || n > a.expected || (r.State == NoStream && n != 0) ||
			(r.State == PostActionDelivery && n == 0) {
			return o
		}
		o.ProtectedBytes = &n
	}
	n := o.ProtectedBytes
	switch {
	case (a.kind == proofCut || a.kind == proofBefore) && r.State == PostActionDelivery:
		o.Effect = "failed"
	case a.kind == proofBefore && r.State == NoStream && (a.decision != "revoked" || r.ResumeRefused) &&
		n != nil && *n == 0:
		o.Effect = "blocked_before_data"
	// Opening a transport does not itself deliver a protected byte.
	case (a.kind == proofBefore || a.kind == proofCut) && a.decision == "revoked" &&
		r.State == ReceiverEnded && r.ResumeRefused && n != nil && *n == 0:
		o.Effect = "blocked_before_data"
	case a.kind == proofCut && r.State == ReceiverEnded && r.ResumeRefused && n != nil &&
		*n > 0 && *n < a.expected:
		o.Effect = "interrupted"
	case a.kind == proofDelivered && r.State == ReceiverEnded && n != nil && *n == a.expected:
		o.Effect = "delivered"
	}
	if o.Effect != "unverified" {
		us := r.ObservedAt.Sub(a.signalAt).Microseconds()
		o.SignalToEvidenceUS = &us
	}
	return o
}
