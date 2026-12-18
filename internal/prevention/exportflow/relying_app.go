package exportflow

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	maxRelyingBytes = 64 << 10
	maxRelyingChunk = 4 << 10
)

// ErrExportGenerationStopped distinguishes a local approved generation fence
// from an unknown or unauthorized application operation.
var ErrExportGenerationStopped = errWorkloadContained

// RelyingExportRule is supplied by a trusted installer, not a request.
type RelyingExportRule struct {
	Workload, Identity, Resource ID
	MayContain                   bool
}

// RelyingExportHost is a private in-process capability. Related capabilities
// are installed at separate app, response, and receive control points.
// They are not serialized credentials.
// Distinct field names also prevent Go conversions between role capabilities.
type RelyingExportHost struct{ owner *workloadTrial }
type RelyingExporter struct {
	trial *workloadTrial
	key   trialIdentity
}
type ExportResponse struct{ responder *workloadTrial }
type ExportObserver struct{ observer *workloadTrial }

// NewRelyingExportHost embeds the existing controlled-flow and workload
// authorities. It never installs a network dialer: the only transport is
// a per-grant in-memory pipe, and no caller supplies an address or transport.
func NewRelyingExportHost(mode Mode, allowed []RelyingExportRule) (*RelyingExportHost, ExportResponse, ExportObserver, error) {
	if len(allowed) == 0 || len(allowed) > maxTrialWorkloads {
		return nil, ExportResponse{}, ExportObserver{}, ErrPolicy
	}
	// Satisfy the reused loopback-only tuple validator without opening a port.
	internal := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 1)
	rules := make([]trialRule, 0, len(allowed))
	for _, row := range allowed {
		rules = append(rules, trialRule{
			workload:   row.Workload,
			scope:      Scope{IdentityID: row.Identity, ResourceID: row.Resource, Destination: internal},
			mayContain: row.MayContain,
		})
	}
	w, err := newWorkloadTrial(mode, rules)
	if err != nil {
		return nil, ExportResponse{}, ExportObserver{}, err
	}
	// Replace the standalone TCP trial default before exposing any capability.
	w.gate.dial = func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, ErrTransport }
	return &RelyingExportHost{w}, ExportResponse{w}, ExportObserver{w}, nil
}

// EnrollApp is a trusted setup action after the host has independently
// verified the caller owns exactly this configured workload and resource.
func (h *RelyingExportHost) EnrollApp(workload, identity, resource ID) (RelyingExporter, error) {
	if h == nil || h.owner == nil {
		return RelyingExporter{}, ErrDenied
	}
	w := h.owner
	w.mu.Lock()
	defer w.mu.Unlock()
	g := w.current[workload]
	if g == nil || g.rule.scope.IdentityID != identity || g.rule.scope.ResourceID != resource {
		return RelyingExporter{}, ErrDenied
	}
	return RelyingExporter{w, g.identity}, nil
}

// ReplaceAppGeneration is for a trusted, settled lifecycle transition. The
// base authority will not replace an active or contained generation.
func (h *RelyingExportHost) ReplaceAppGeneration(old RelyingExporter) (RelyingExporter, error) {
	if h == nil || h.owner == nil || h.owner != old.trial {
		return RelyingExporter{}, ErrDenied
	}
	next, err := h.owner.restart(old.key)
	if err != nil {
		return RelyingExporter{}, err
	}
	return RelyingExporter{h.owner, next}, nil
}

type PreparedExport struct{ state *preparedExportState }

type preparedExportState struct {
	stream *trialStream

	sendMu sync.Mutex
	body   string // immutable exact artifact; never accepted from a write call
	next   int
	closed bool

	pipe *localExportPipe
}

// The roster and the receiver retain this state, never the producer's artifact.
type localExportPipe struct {
	destination netip.AddrPort
	expires     time.Time

	mu                 sync.Mutex
	readMu             sync.Mutex
	receiver           net.Conn
	attached           bool
	revocationRecorded bool
	facts              localReceiveFacts
}

type localReceiveFacts struct {
	created, terminal           bool
	bytes, lastBytes            int64
	lastStart, lastFinish, seen time.Time
	resumeRefusedAt             time.Time // first actual post-cut rejection of this grant
}

// Prepare binds an immutable, application-owned artifact to the current
// exact roster before even creating a receiver, and never sends bytes.
func (a RelyingExporter) Prepare(artifact string, ttl time.Duration) (PreparedExport, error) {
	if a.trial == nil {
		return PreparedExport{}, ErrDenied
	}
	if len(artifact) == 0 || len(artifact) > maxRelyingBytes {
		return PreparedExport{}, ErrSize
	}
	s, err := a.trial.issue(a.key, int64(len(artifact)), ttl)
	if err != nil {
		return PreparedExport{}, err
	}
	pipe := &localExportPipe{destination: s.flow.Target().Scope.Destination, expires: s.flow.expires}
	p := &preparedExportState{stream: s, body: strings.Clone(artifact), pipe: pipe}
	s.flow.mu.Lock()
	s.flow.dial = pipe.openInMemory
	s.flow.mu.Unlock()
	return PreparedExport{p}, nil
}

func (p *localExportPipe) openInMemory(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if dst != p.destination || ctx.Err() != nil {
		return nil, ErrTransport
	}
	sender, receiver := net.Pipe()
	if err := receiver.SetReadDeadline(p.expires); err != nil {
		_ = sender.Close()
		_ = receiver.Close()
		return nil, ErrTransport
	}
	p.mu.Lock()
	p.receiver, p.facts.created = receiver, true
	p.mu.Unlock()
	return sender, nil
}

func (g PreparedExport) GrantID() ID {
	if g.state == nil {
		return ID{}
	}
	return g.state.stream.flow.Target().GrantID
}

func (g PreparedExport) Open(ctx context.Context) error {
	if g.state == nil {
		return ErrDenied
	}
	if ctx == nil || ctx.Err() != nil {
		return ErrTransport
	}
	p := g.state
	p.pipe.mu.Lock()
	afterCut := p.pipe.revocationRecorded
	p.pipe.mu.Unlock()

	err := p.stream.open(ctx)
	if afterCut && err == ErrRevoked {
		p.pipe.mu.Lock()
		if p.pipe.facts.resumeRefusedAt.IsZero() {
			p.pipe.facts.resumeRefusedAt = time.Now()
		}
		p.pipe.mu.Unlock()
	}
	return err
}

// WriteNext is the actual positive-byte handoff. It can only write the next
// prefix of the already approved artifact, never any newly supplied bytes.
func (g PreparedExport) WriteNext(limit int) (int, error) {
	if g.state == nil {
		return 0, ErrDenied
	}
	if limit <= 0 || limit > maxRelyingChunk {
		return 0, ErrSize
	}
	p := g.state
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.closed {
		return 0, ErrClosed
	}
	if p.next >= len(p.body) {
		return 0, io.EOF
	}
	end := min(p.next+limit, len(p.body))
	n, err := p.stream.Write([]byte(p.body[p.next:end]))
	p.next += n
	if err == ErrTransport {
		// A failed application handoff cannot silently retry the remainder.
		p.closed, p.body, p.next = true, "", 0
		_ = p.stream.Close()
	} else if err == nil && p.next == len(p.body) {
		p.body, p.next = "", 0
	}
	return n, err
}

// Close ends the underlying stream before clearing the local producer data.
func (g PreparedExport) Close() error {
	if g.state == nil {
		return nil
	}
	p := g.state
	err := p.stream.Close()
	p.sendMu.Lock()
	p.closed, p.body, p.next = true, "", 0
	p.sendMu.Unlock()
	return err
}

// Only the separate receiver capability may attach. This wrapper deliberately
// has no Write or Close method and can't be cast back to the in-memory conn.
type localReadSide struct {
	pipe   *localExportPipe
	reader io.Reader
}

func (r localReadSide) Read(b []byte) (int, error) {
	p := r.pipe
	p.readMu.Lock()
	defer p.readMu.Unlock()
	start := time.Now()
	n, err := r.reader.Read(b)
	end := time.Now()
	p.mu.Lock()
	if n > 0 {
		p.facts.bytes += int64(n)
		p.facts.lastBytes, p.facts.lastStart, p.facts.lastFinish = int64(n), start, end
		p.facts.seen = end
	}
	if err == io.EOF {
		p.facts.terminal, p.facts.seen = true, end
	}
	p.mu.Unlock()
	return n, err
}

func (p *localExportPipe) readback() localReceiveFacts {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.facts
}

func (o ExportObserver) owns(g PreparedExport) bool {
	return o.observer != nil && g.state != nil && g.state.stream.trial == o.observer
}

func (o ExportObserver) Reader(g PreparedExport) (io.Reader, error) {
	if !o.owns(g) {
		return nil, ErrDenied
	}
	p := g.state.pipe
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.receiver == nil || p.attached {
		return nil, ErrClosed
	}
	p.attached = true
	return localReadSide{p, p.receiver}, nil
}

type ExportCut struct {
	action Action
	origin *preparedExportState
}

func (c ExportCut) Report() Outcome { return c.action.Evaluate(nil) }

// CutStream acts on one exact owned grant. The host installed the authority
// explicitly; possession of an ID, event or export receipt cannot invoke it.
func (r ExportResponse) CutStream(g PreparedExport) ExportCut {
	if r.responder == nil || g.state == nil || g.state.stream.trial != r.responder {
		return ExportCut{action: Action{decision: "unverified_target", execution: "not_run"}}
	}
	w, s := r.responder, g.state.stream
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.online || s.allowedLocked(false) != nil || !s.gen.rule.mayContain {
		return ExportCut{action: Action{decision: "unverified_target", execution: "not_run"}}
	}
	// Sole installed transport is the app's bounded in-memory pipe; close
	// cannot call back into the roster or touch any other resource.
	a := s.flow.Interrupt(s.flow.Target())
	if a.decision == "revoked" {
		// Publish only after the cut has returned. An initial Open already
		// in flight when the cut happened does not count as a later retry.
		g.state.pipe.mu.Lock()
		g.state.pipe.revocationRecorded = true
		g.state.pipe.mu.Unlock()
	}
	return ExportCut{action: a, origin: g.state}
}

func (o ExportObserver) CheckStream(c ExportCut, origin PreparedExport, proof Receipt) Outcome {
	if !o.owns(origin) || origin.state != c.origin {
		return c.Report()
	}
	return checkStreamReceipt(c.action, origin.state.pipe.readback(), proof)
}

// checkStreamReceipt consumes only receiver facts read by the exact owner
// guard above. A terminal state is not evidence of when the last byte was
// received. Retain a known total without claiming a timed interception.
func checkStreamReceipt(a Action, facts localReceiveFacts, proof Receipt) Outcome {
	cut := a.finishedAt
	timedLastRead := facts.lastBytes > 0 && !facts.lastStart.IsZero() &&
		!facts.lastFinish.IsZero() && !facts.lastFinish.Before(facts.lastStart)
	deliveredAfter := timedLastRead && !cut.IsZero() && facts.lastStart.After(cut)
	if facts.seen.After(proof.ObservedAt) || (proof.ProtectedBytes != nil && *proof.ProtectedBytes != facts.bytes) ||
		(proof.State == NoStream && facts.created) || (proof.State == ReceiverEnded && !facts.terminal) ||
		(proof.State == PostActionDelivery && !deliveredAfter) {
		return a.Evaluate(nil)
	}
	proof.ResumeRefused = proof.ResumeRefused && observedForAction(cut, facts.resumeRefusedAt, proof.ObservedAt)
	if proof.State == ReceiverEnded && facts.lastBytes > 0 && (a.kind == proofBefore || a.kind == proofCut) {
		switch {
		case deliveredAfter:
			// A final EOF does not cancel independently observed late data.
			proof.State = PostActionDelivery
		case cut.IsZero() || !timedLastRead || !facts.lastFinish.Before(cut):
			// A read spanning or tying the cutoff cannot prove a partial
			// interception. The observed total may still be reported.
			proof.ResumeRefused = false
		}
	}
	return a.Evaluate(&proof)
}

// A readback can only use evidence that already existed in its causal window.
func observedForAction(completed, observed, readback time.Time) bool {
	return !completed.IsZero() && !observed.IsZero() && !observed.Before(completed) && readback.After(observed)
}

type GenerationApproval struct{ signal workloadSignal }
type GenerationCut struct {
	trial  *workloadTrial
	action workloadAction
}

func (c GenerationCut) Report() workloadOutcome { return c.action.evaluate(nil) }

// ApproveGenerationCut is for an enrolled responder that already verified a
// local incident. It also checks the exact originating grant is still live.
func (r ExportResponse) ApproveGenerationCut(origin PreparedExport) (GenerationApproval, error) {
	if r.responder == nil || origin.state == nil || origin.state.stream.trial != r.responder {
		return GenerationApproval{}, ErrDenied
	}
	s := origin.state.stream
	observation, err := r.responder.attest(s, s.gen.identity, true)
	return GenerationApproval{observation}, err
}

func (r ExportResponse) CutGeneration(approval GenerationApproval) GenerationCut {
	if r.responder == nil || approval.signal.verifiedBy != r.responder {
		return GenerationCut{action: workloadAction{decision: "unverified_target", execution: "not_run"}}
	}
	return GenerationCut{r.responder, r.responder.contain(approval.signal)}
}

// GrantReadback and GenerationReadback are facts delivered by the separate
// trusted receiver, never user claims or writer counts. No wire binds them.
type GrantReadback struct {
	Grant         PreparedExport
	Terminal      bool
	Before, After *int64
}

type GenerationReadback struct {
	Binding           Binding
	Origin            PreparedExport
	ObservedAt        time.Time
	Streams           []GrantReadback
	FreshRefused      bool
	ResumeRefused     bool
	NewProtectedBytes *int64
}

func (o ExportObserver) CheckGeneration(c GenerationCut, proof GenerationReadback) workloadOutcome {
	if !o.owns(proof.Origin) || c.trial != o.observer || proof.Origin.GrantID() != c.action.binding.GrantID ||
		len(proof.Streams) > maxTrialGrants ||
		(proof.NewProtectedBytes != nil && (*proof.NewProtectedBytes != 0 || !proof.FreshRefused)) {
		return c.Report()
	}
	gen := proof.Origin.state.stream.gen
	if gen == nil {
		return c.Report()
	}
	o.observer.mu.Lock()
	var freshAt, resumeAt time.Time
	if gen.action != nil && gen.action.binding == c.action.binding {
		freshAt, resumeAt = gen.freshRefusedAt, gen.resumeRefusedAt
	}
	o.observer.mu.Unlock()

	cut := c.action.finishedAt
	w := workloadWitness{
		binding: proof.Binding, subject: gen.identity, at: proof.ObservedAt,
		freshRefused:  proof.FreshRefused && observedForAction(cut, freshAt, proof.ObservedAt),
		resumeRefused: proof.ResumeRefused && observedForAction(cut, resumeAt, proof.ObservedAt),
	}
	if w.freshRefused {
		// There is no receiving endpoint for a denied fresh grant. Keep this
		// audit value unknown until both the exact refusal and its readback agree.
		w.newProtectedBytes = proof.NewProtectedBytes
	}
	for _, row := range proof.Streams {
		if !o.owns(row.Grant) || row.Grant.state.stream.gen != gen {
			return c.Report()
		}
		facts := row.Grant.state.pipe.readback()
		if !row.matches(facts, c.action.finishedAt, proof.ObservedAt) {
			return c.Report()
		}
		w.streams = append(w.streams, trialStreamWitness{grant: row.Grant.GrantID(),
			terminal: row.Terminal, before: row.observedBefore(facts, c.action.finishedAt), after: row.After})
	}
	return c.action.evaluate(&w)
}

func (row GrantReadback) matches(f localReceiveFacts, cut, observed time.Time) bool {
	if f.seen.After(observed) || (row.Terminal && f.created && !f.terminal) {
		return false
	}
	if row.Before != nil && (*row.Before < 0 || *row.Before > f.bytes) {
		return false
	}
	if row.After == nil {
		return true
	}
	n := *row.After
	if n < 0 || n > f.bytes ||
		(n == 0 && f.bytes != 0 && !f.lastFinish.Before(cut)) ||
		(n > 0 && (n > f.lastBytes || !f.lastStart.After(cut))) {
		// A read spanning the cutoff cannot independently time delivery.
		return false
	}
	return row.Before == nil || *row.Before == f.bytes-n
}

func (row GrantReadback) observedBefore(f localReceiveFacts, cut time.Time) *int64 {
	// A reported terminal grant has already been checked against actual
	// receiver EOF (if opened). A nonterminal read can be in flight; even a
	// current zero or the last recorded positive total is then not final.
	if !row.Terminal || row.Before == nil || cut.IsZero() {
		return nil
	}
	n := *row.Before
	if f.bytes == 0 && n == 0 {
		return &n
	}
	if f.lastBytes <= 0 || f.lastStart.IsZero() || f.lastFinish.IsZero() || f.lastFinish.Before(f.lastStart) {
		return nil
	}
	// Reads are serialized. A last positive read strictly before cutoff proves
	// the entire observed total was before it. A single positive read strictly
	// after cutoff proves zero beforehand. Otherwise we do not know the split.
	if (f.lastFinish.Before(cut) && n == f.bytes) ||
		(f.lastStart.After(cut) && f.lastBytes == f.bytes && n == 0) {
		return &n
	}
	return nil
}
