package core

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

// A hold can affect only future admission decisions for an explicitly enrolled,
// dedicated workload principal. No sensor, alert, prompt or IP score can set it.
type GatewayHoldRule struct {
	Name        string `yaml:"name"`
	Operator    string `yaml:"operator"`
	Seconds     int    `yaml:"seconds"`
	RateDenials int    `yaml:"rate_denials,omitempty"`
}
type GatewayHoldState struct {
	Running     int        `json:"tracked_running"`
	Interrupted int        `json:"cancel_requested"`
	Prevented   int        `json:"cancelled_before_dispatch"`
	Drained     int        `json:"returned_after_cancel"`
	Name        string     `json:"name"`
	Revision    string     `json:"revision"`
	Seconds     int        `json:"seconds"`
	RateDenials int        `json:"rate_denials"`
	Started     *time.Time `json:"started,omitempty"`
	Until       *time.Time `json:"until,omitempty"`
	Ended       *time.Time `json:"ended,omitempty"`
	State       string     `json:"state"`
	Trigger     string     `json:"trigger,omitempty"`
	Denied      uint64     `json:"denied_during_hold"`
	Total       uint64     `json:"total_holds"`
}
type GatewayHoldCommand struct {
	Name      string `json:"name"`
	Revision  string `json:"revision"`
	Operation string `json:"operation"`
}

type gatewayHold struct {
	jobs    map[*trackedJob]bool
	mu      sync.Mutex
	now     func() time.Time
	state   GatewayHoldState
	until   time.Time
	denials []time.Time
}

var holdName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
var ErrHoldConflict = errors.New("hold changed or unavailable, refresh workload state")

func (p *ManagementAccessPolicy) compileHolds(cfg ManagementAccessConfig) error {
	if len(cfg.Holds) == 0 {
		return nil
	}
	if !cfg.RequireGrants || len(cfg.Holds) > 128 {
		return errors.New("workload holds require scoped grants and at most 128 rules")
	}
	p.holds = make(map[string]*gatewayHold)
	p.namedHolds = make(map[string]*gatewayHold)
	for _, rule := range cfg.Holds {
		eligible := false
		for _, g := range cfg.Grants {
			if g.Operator == rule.Operator {
				eligible = true
				break
			}
		}
		if !eligible || !holdName.MatchString(rule.Name) || p.holds[rule.Operator] != nil || p.namedHolds[rule.Name] != nil || rule.Seconds < 1 || rule.Seconds > 300 || (rule.RateDenials != 0 && (rule.RateDenials < 2 || rule.RateDenials > 100)) {
			return errors.New("expected unique workload names and enrolled operators, 1-300 seconds, and 0 or 2-100 rate denials")
		}
		h := &gatewayHold{now: time.Now, state: GatewayHoldState{Name: rule.Name, Revision: uuid.NewString(), Seconds: rule.Seconds, RateDenials: rule.RateDenials, State: "ready"}}
		p.holds[rule.Operator] = h
		p.namedHolds[rule.Name] = h
	}
	return nil
}
func stampUTC(t time.Time) *time.Time { v := t.UTC(); return &v }
func (h *gatewayHold) start(now time.Time, reason string) {
	h.denials = nil
	h.until = now.Add(time.Duration(h.state.Seconds) * time.Second)
	h.state = GatewayHoldState{Name: h.state.Name, Seconds: h.state.Seconds, RateDenials: h.state.RateDenials, State: "paused", Revision: uuid.NewString(), Started: stampUTC(now), Until: stampUTC(h.until), Trigger: reason, Total: h.state.Total + 1}
	for job := range h.jobs {
		if !h.jobs[job] {
			h.jobs[job] = true
			job.cancel()
		}
		h.state.Interrupted++
	}
}
func (h *gatewayHold) finish(now time.Time, state string) {
	h.state.Revision = uuid.NewString()
	h.state.State = state
	h.state.Ended = stampUTC(now)
}
func (h *gatewayHold) expire(now time.Time) {
	if h.state.State == "paused" && !now.Before(h.until) {
		h.finish(h.until, "expired")
	}
}
func (h *gatewayHold) snapshot() GatewayHoldState {
	s := h.state
	s.Running = len(h.jobs)
	if s.Started != nil {
		s.Started = stampUTC(*s.Started)
		s.Until = stampUTC(*s.Until)
	}
	if s.Ended != nil {
		s.Ended = stampUTC(*s.Ended)
	}
	return s
}

// Serialize admission and transitions only within this workload. A trusted
// identity, source and exact grant are required before entering this path.
func (h *gatewayHold) admit(g *operationWindow, job *trackedJob) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.expire(now)
	if h.state.State == "paused" {
		h.state.Denied++
		return "workload_paused"
	}
	if job != nil && len(h.jobs) >= 1024 {
		return "workload_busy"
	}
	reason := g.check(true)
	if reason == "" && job != nil {
		if h.jobs == nil {
			h.jobs = make(map[*trackedJob]bool)
		}
		h.jobs[job] = false
		job.hold = h
	}
	if reason != "operation_rate_limited" || h.state.RateDenials == 0 {
		return reason
	}
	kept := h.denials[:0]
	for _, t := range h.denials {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	h.denials = append(kept, now)
	if len(h.denials) >= h.state.RateDenials {
		h.start(now, "rate_denials")
	}
	return reason
}

type trackedJob struct {
	hold   *gatewayHold
	cancel context.CancelFunc
}

// BeginWorkload binds a job to its admission decision. Finish records whether
// dispatch began and whether the handler returned normally. An interrupted
// handler with no normal return stays unconfirmed.
func (p *ManagementAccessPolicy) BeginWorkload(parent context.Context, req ManagementAccessRequest) (context.Context, func(dispatched, returned bool), ManagementAccessDecision) {
	if parent == nil || parent.Err() != nil || p == nil || p.holds[req.Operator] == nil {
		return nil, func(bool, bool) {}, ManagementAccessDecision{Reason: "workload_unavailable"}
	}
	ctx, cancel := context.WithCancel(parent)
	job := &trackedJob{cancel: cancel}
	decision := p.decide(req, true, job)
	if !decision.Allowed || job.hold == nil {
		cancel()
		return nil, func(bool, bool) {}, decision
	}
	finish := func(dispatched, returned bool) {
		cancel()
		h := job.hold
		h.mu.Lock()
		if h.jobs[job] {
			if !dispatched {
				h.state.Prevented++
			} else if returned {
				h.state.Drained++
			}
		}
		delete(h.jobs, job)
		h.mu.Unlock()
	}
	return ctx, finish, decision
}

func (p *ManagementAccessPolicy) GatewayHolds() []GatewayHoldState {
	out := []GatewayHoldState{}
	if p == nil {
		return out
	}
	for _, h := range p.namedHolds {
		h.mu.Lock()
		h.expire(h.now())
		out = append(out, h.snapshot())
		h.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (p *ManagementAccessPolicy) ChangeGatewayHold(cmd GatewayHoldCommand) (GatewayHoldState, error) {
	if p == nil || p.namedHolds[cmd.Name] == nil {
		return GatewayHoldState{}, ErrHoldConflict
	}
	h := p.namedHolds[cmd.Name]
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.expire(now)
	if h.state.Revision != cmd.Revision {
		return GatewayHoldState{}, ErrHoldConflict
	}
	switch {
	case cmd.Operation == "pause" && h.state.State != "paused":
		h.start(now, "operator")
	case cmd.Operation == "release" && h.state.State == "paused":
		h.finish(now, "released")
	default:
		return GatewayHoldState{}, ErrHoldConflict
	}
	return h.snapshot(), nil
}
