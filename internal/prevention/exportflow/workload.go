package exportflow

import (
	"context"
	"errors"
	"sync"
	"time"
)

// This opt-in coordinator is only for an isolated application fixture. It
// receives owners from its trusted local roster, not events or OS process IDs.
const (
	maxTrialWorkloads = 8
	maxTrialGrants    = 8
	trialSignalAge    = 5 * time.Second
)

var (
	errWorkloadContained = errors.New("controlled workload generation contained")
	errWorkloadAuthority = errors.New("workload ownership unavailable")
	errWorkloadCapacity  = errors.New("controlled workload grant capacity reached")
)

type trialIdentity struct {
	instance   ID
	workload   ID
	generation ID
	owner      ID
}

type trialRule struct {
	workload   ID
	scope      Scope
	mayContain bool
}

type workloadTrial struct {
	mu        sync.Mutex
	gate      *Gateway
	current   map[ID]*trialGeneration
	authority ID
	online    bool
}

type trialGeneration struct {
	identity trialIdentity
	rule     trialRule
	grants   map[ID]*trialStream
	action   *workloadAction

	// These belong to this generation and its sole completed action.
	// Guarded by the roster mutex; never set by receiver input.
	freshRefusedAt, resumeRefusedAt time.Time
}

type trialStream struct {
	trial *workloadTrial
	gen   *trialGeneration
	flow  *Flow
	ready bool // guarded by trial.mu; no writes while authority rechecks admission
}

func newWorkloadTrial(mode Mode, rules []trialRule) (*workloadTrial, error) {
	if len(rules) == 0 || len(rules) > maxTrialWorkloads {
		return nil, ErrPolicy
	}
	scopes := make([]Scope, 0, len(rules))
	for _, r := range rules {
		scopes = append(scopes, r.scope)
	}
	gate, err := New(mode, scopes)
	if err != nil {
		return nil, err
	}
	w := &workloadTrial{gate: gate, current: make(map[ID]*trialGeneration), authority: newID(), online: true}
	for _, r := range rules {
		if r.workload == (ID{}) || w.current[r.workload] != nil {
			return nil, ErrPolicy
		}
		w.current[r.workload] = w.generation(r)
	}
	return w, nil
}

func (w *workloadTrial) generation(r trialRule) *trialGeneration {
	return &trialGeneration{
		identity: trialIdentity{instance: w.gate.instance, workload: r.workload, generation: newID(), owner: r.scope.IdentityID},
		rule:     r, grants: make(map[ID]*trialStream),
	}
}

func (w *workloadTrial) identity(id ID) trialIdentity {
	w.mu.Lock()
	defer w.mu.Unlock()
	if g := w.current[id]; g != nil {
		return g.identity
	}
	return trialIdentity{}
}

// restart is the fixture app's controlled lifecycle, not a remote reset or
// a way to reauthorize a contained generation.
func (w *workloadTrial) restart(key trialIdentity) (trialIdentity, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	g := w.current[key.workload]
	if !w.online {
		return trialIdentity{}, errWorkloadAuthority
	}
	if g == nil || g.identity != key || g.action != nil || len(g.grants) != 0 {
		return trialIdentity{}, ErrDenied
	}
	fresh := w.generation(g.rule)
	w.current[key.workload] = fresh
	return fresh.identity, nil
}

func (w *workloadTrial) authorityAvailable(available bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.online != available {
		w.online, w.authority = available, newID()
	}
}

func (w *workloadTrial) issue(key trialIdentity, n int64, ttl time.Duration) (*trialStream, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	g := w.current[key.workload]
	if g == nil || g.identity != key {
		return nil, ErrDenied
	}
	if g.action != nil {
		// Observe an actual, otherwise valid request by the exact current
		// application. An invalid size/lifetime or a fence still settling
		// must not later stand in for a fresh admission check.
		if !g.action.finishedAt.IsZero() && g.freshRefusedAt.IsZero() && n > 0 && n <= maxBytes &&
			ttl > 0 && ttl <= maxLifetime {
			g.freshRefusedAt = time.Now()
		}
		return nil, errWorkloadContained
	}
	if !w.online {
		return nil, errWorkloadAuthority
	}
	if len(g.grants) >= maxTrialGrants {
		return nil, errWorkloadCapacity
	}
	f, err := w.gate.Issue(g.rule.scope, n, ttl)
	if err != nil {
		return nil, err
	}
	s := &trialStream{trial: w, gen: g, flow: f}
	g.grants[f.Target().GrantID] = s
	return s, nil
}

func (s *trialStream) allowedLocked(newTransport bool) error {
	w := s.trial
	g := w.current[s.gen.identity.workload]
	if g != s.gen || g.grants[s.flow.Target().GrantID] != s {
		return ErrDenied
	}
	if g.action != nil {
		return errWorkloadContained
	}
	if newTransport && !w.online {
		return errWorkloadAuthority
	}
	return nil
}

func (s *trialStream) open(ctx context.Context) error {
	w := s.trial
	w.mu.Lock()
	epoch, err := w.authority, s.allowedLocked(true)
	if g := s.gen; err == errWorkloadContained && ctx.Err() == nil && !g.action.finishedAt.IsZero() &&
		g.action.binding.GrantID == s.flow.Target().GrantID && g.resumeRefusedAt.IsZero() && s.flow.expires.After(time.Now()) {
		// The active origin named by the completed action must actually retry.
		// A different reserved grant or a post-dial fence is not that check.
		g.resumeRefusedAt = time.Now()
	}
	w.mu.Unlock()
	if err != nil {
		return err
	}

	_, err = s.flow.Open(ctx, s.flow.Target())
	w.mu.Lock()
	errFence := s.allowedLocked(true)
	if errFence == nil && epoch != w.authority {
		errFence = errWorkloadAuthority
	}
	if err == nil && errFence == nil {
		s.ready = true
	}
	w.mu.Unlock()
	if errFence != nil {
		if err == nil {
			_ = s.flow.Close()
		}
		return errFence
	}
	return err
}

func (s *trialStream) Write(p []byte) (int, error) {
	w := s.trial
	w.mu.Lock()
	err, ready := s.allowedLocked(false), s.ready
	w.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if !ready {
		return 0, ErrClosed
	}
	return s.flow.Write(p)
}

func (s *trialStream) Close() error {
	if err := s.flow.Close(); err != nil {
		return err
	}
	w := s.trial
	w.mu.Lock()
	defer w.mu.Unlock()
	if s.gen.action == nil && s.gen.grants[s.flow.Target().GrantID] == s {
		delete(s.gen.grants, s.flow.Target().GrantID)
	}
	return nil
}

type workloadSignal struct {
	verifiedBy *workloadTrial
	authority  ID
	subject    trialIdentity
	origin     ID
	alert      ID
	at         time.Time
}

// Only the trusted fixture can confirm an unauthorized operation. This
// function checks independently owned, current generation and stream facts;
// it is not called directly from a detector, user payload or AI opinion.
func (w *workloadTrial) attest(s *trialStream, subject trialIdentity, confirmed bool) (workloadSignal, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	g := w.current[subject.workload]
	if !w.online {
		return workloadSignal{}, errWorkloadAuthority
	}
	if !confirmed || g == nil || g.identity != subject || g.action != nil || s == nil || s.trial != w || s.gen != g {
		return workloadSignal{}, ErrDenied
	}
	origin := s.flow.Target().GrantID
	if g.grants[origin] != s || !s.ready {
		return workloadSignal{}, ErrDenied
	}
	s.flow.mu.Lock()
	defer s.flow.mu.Unlock()
	now := time.Now()
	if !s.liveLocked(now) {
		return workloadSignal{}, ErrDenied
	}
	return workloadSignal{
		verifiedBy: w, authority: w.authority, subject: g.identity, origin: origin, alert: newID(), at: now,
	}, nil
}

// Both the workload roster and the owned flow must be locked.
func (s *trialStream) liveLocked(now time.Time) bool {
	return s.ready && s.flow.conn != nil && !s.flow.closed && !s.flow.revoked && s.flow.expires.After(now)
}

func (w *workloadTrial) contain(e workloadSignal) workloadAction {
	a := workloadAction{
		binding: Binding{InstanceID: w.gate.instance, GrantID: e.origin, AlertID: e.alert, ActionID: newID()},
		subject: e.subject, signalAt: e.at, decision: "unverified_target", execution: "not_run",
	}
	w.mu.Lock()
	g := w.current[e.subject.workload]
	now := time.Now()
	switch {
	case !w.online:
		a.decision = "authority_unavailable"
	case e.verifiedBy != w || e.authority != w.authority || g == nil || g.identity != e.subject ||
		e.at.IsZero() || e.at.After(now) || now.Sub(e.at) > trialSignalAge || e.alert == (ID{}):
	case g.action != nil:
		if a.binding.GrantID == g.action.binding.GrantID && a.binding.AlertID == g.action.binding.AlertID {
			a = *g.action // same observation; never close its streams again
		} else {
			a.decision = "already_contained"
		}
	case g.grants[e.origin] == nil:
	default:
		origin := g.grants[e.origin]
		origin.flow.mu.Lock()
		now := time.Now()
		if !origin.liveLocked(now) || e.at.After(now) || now.Sub(e.at) > trialSignalAge {
			origin.flow.mu.Unlock()
			break
		}
		if !g.rule.mayContain {
			a.decision = "policy_not_enabled"
			origin.flow.mu.Unlock()
			break
		}
		if w.gate.mode == ModeDryRun {
			a.decision, a.execution = "would_contain", "dry_run"
			origin.flow.mu.Unlock()
			break
		}
		a.decision, a.execution = "contain_generation", "pending"
		a.expected = make(map[ID]int64, len(g.grants))
		streams := make([]*Flow, 0, len(g.grants))
		for id, s := range g.grants {
			a.expected[id] = s.flow.expected
			streams = append(streams, s.flow)
		}
		// Fence new intake and write/resume checks before releasing the
		// lock. Close can cancel a dial; don't block unrelated workloads.
		pending := a
		g.action = &pending
		origin.flow.mu.Unlock()
		w.mu.Unlock()

		a.execution = "executed"
		for _, f := range streams {
			if f.Close() != nil {
				a.execution = "failed"
			}
		}
		a.finishedAt = time.Now()
		w.mu.Lock()
		*g.action = a
		w.mu.Unlock()
		return a
	}
	w.mu.Unlock()
	return a
}
