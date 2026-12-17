package exportflow

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func trialFixture(t *testing.T, mode Mode, optionalPolicy ...bool) (*workloadTrial, []trialIdentity, *net.TCPListener) {
	t.Helper()
	l, addr := listened(t)
	scope := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	rules := make([]trialRule, len(optionalPolicy))
	for i, allow := range optionalPolicy {
		rules[i] = trialRule{workload: newID(), scope: scope, mayContain: allow}
	}
	w, err := newWorkloadTrial(mode, rules)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]trialIdentity, len(rules))
	for i, r := range rules {
		keys[i] = w.identity(r.workload)
	}
	return w, keys, l
}

func trialGrant(t *testing.T, w *workloadTrial, key trialIdentity, n int64) *trialStream {
	t.Helper()
	s, err := w.issue(key, n, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func trialOpen(t *testing.T, s *trialStream, l *net.TCPListener) *net.TCPConn {
	t.Helper()
	if err := s.open(t.Context()); err != nil {
		t.Fatal(err)
	}
	return accepted(t, l)
}

func trialWrite(t *testing.T, s *trialStream, payload string) {
	t.Helper()
	if n, err := s.Write([]byte(payload)); n != len(payload) || err != nil {
		t.Fatalf("controlled fixture write = %d, %v", n, err)
	}
}

func trialEvidence(t *testing.T, w *workloadTrial, s *trialStream) workloadSignal {
	t.Helper()
	e, err := w.attest(s, s.gen.identity, true)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func logWorkload(t *testing.T, label string, o workloadOutcome) {
	t.Helper()
	data, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	shape := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &shape); err != nil || len(shape) != 10 {
		t.Fatal("unexpected public fields in fixture outcome")
	}
	for _, k := range []string{"instance_id", "grant_id", "alert_id", "action_id"} {
		if !token.Match(shape[k]) {
			t.Fatalf("nonopaque internal reference: %s", k)
		}
	}
	t.Logf("%s: %s", label, data)
}

func expectReceipt(t *testing.T, label string, o workloadOutcome, effect string, before, after *int64) {
	t.Helper()
	if o.Effect != effect || !sameCount(o.ProtectedBytesBefore, before) ||
		!sameCount(o.ProtectedBytesAfter, after) {
		t.Fatalf("%s: wrong effect or count (%s)", label, o.Effect)
	}
	if (o.SignalToEvidenceUS == nil) != (effect == "unverified") ||
		(o.SignalToEvidenceUS != nil && *o.SignalToEvidenceUS < 0) {
		t.Fatalf("%s: unproved or absent containment timing", label)
	}
	logWorkload(t, label, o)
}

func sameCount(a, b *int64) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func TestWorkloadTrialCutsOwnedGenerationAndProvesEffect(t *testing.T) {
	w, keys, l := trialFixture(t, ModeLoopbackTrial, true, true)
	target := trialGrant(t, w, keys[0], 12)
	sameWorkload := trialGrant(t, w, keys[0], 14)
	reserved := trialGrant(t, w, keys[0], 8)
	unrelated := trialGrant(t, w, keys[1], 6)
	first := trialOpen(t, target, l)
	second := trialOpen(t, sameWorkload, l)
	control := trialOpen(t, unrelated, l)
	if first.RemoteAddr().(*net.TCPAddr).AddrPort().Addr() != control.RemoteAddr().(*net.TCPAddr).AddrPort().Addr() ||
		keys[0].owner != keys[1].owner {
		t.Fatal("benign workload did not share the fixture address and owner")
	}
	trialWrite(t, target, "one")
	trialWrite(t, sameWorkload, "other")
	trialWrite(t, unrelated, "ok")
	n1 := recv(t, first, "one")
	n2 := recv(t, second, "other")
	unaffected := recv(t, control, "ok")

	e := trialEvidence(t, w, target)
	a := w.contain(e)
	if a.execution != "executed" || a.binding.GrantID != target.flow.Target().GrantID ||
		a.binding.InstanceID != keys[0].instance || a.binding.AlertID != e.alert {
		t.Fatal("wrong scoped action")
	}
	if repeat := w.contain(e); repeat.binding != a.binding || repeat.finishedAt != a.finishedAt {
		t.Fatal("duplicate signal executed a new workload cut")
	}
	expectReceipt(t, "executed_without_observer", a.evaluate(nil), "unverified", nil, nil)
	if _, err := w.issue(keys[0], 4, time.Second); !errors.Is(err, errWorkloadContained) {
		t.Fatalf("fresh protected grant after scope cut: %v", err)
	}
	for _, s := range []*trialStream{target, sameWorkload, reserved} {
		if err := s.open(t.Context()); !errors.Is(err, errWorkloadContained) {
			t.Fatalf("old protected grant after scope cut: %v", err)
		}
		if n, err := s.Write([]byte("next")); n != 0 || !errors.Is(err, errWorkloadContained) {
			t.Fatalf("old protected write after scope cut: %d, %v", n, err)
		}
	}

	after1, after2 := end(t, first), end(t, second)
	if after1 != 0 || after2 != 0 {
		t.Fatalf("controlled receiver observed post-cut delivery: %d + %d", after1, after2)
	}
	zero := int64(0)
	proof := workloadWitness{
		binding: a.binding, subject: keys[0], at: quiet(t, l), freshRefused: true, resumeRefused: true,
		newProtectedBytes: &zero, streams: []trialStreamWitness{
			{grant: target.flow.Target().GrantID, terminal: true, before: &n1, after: &after1},
			{grant: sameWorkload.flow.Target().GrantID, terminal: true, before: &n2, after: &after2},
			{grant: reserved.flow.Target().GrantID, terminal: true, before: &zero, after: &zero},
		},
	}
	before := n1 + n2
	if before != 8 {
		t.Fatalf("fixture protected pre-cut delivery = %d", before)
	}
	expectReceipt(t, "independently_verified_generation_containment", a.evaluate(&proof), "workload_contained", &before, &zero)

	missing := proof
	missing.streams = missing.streams[:2]
	expectReceipt(t, "only_two_of_three_grants_observed", a.evaluate(&missing), "unverified", nil, nil)
	bad := proof
	bad.binding.GrantID = unrelated.flow.Target().GrantID
	expectReceipt(t, "foreign_grant_receipt", a.evaluate(&bad), "unverified", nil, nil)
	bad = proof
	bad.subject.generation = newID()
	expectReceipt(t, "foreign_generation_receipt", a.evaluate(&bad), "unverified", nil, nil)
	bad = proof
	bad.at = a.finishedAt.Add(-time.Nanosecond)
	expectReceipt(t, "receipt_before_execution_returned", a.evaluate(&bad), "unverified", nil, nil)
	bad = proof
	bad.resumeRefused = false
	expectReceipt(t, "missing_independent_retry", a.evaluate(&bad), "unverified", &before, &zero)
	bad = proof
	bad.streams = append([]trialStreamWitness(nil), proof.streams...)
	bad.streams[1] = bad.streams[0]
	expectReceipt(t, "duplicate_grant_receipt", a.evaluate(&bad), "unverified", nil, nil)

	trialWrite(t, unrelated, "safe")
	unaffected += recv(t, control, "safe")
	if err := unrelated.Close(); err != nil {
		t.Fatal(err)
	}
	unaffected += end(t, control)
	if unaffected != 6 {
		t.Fatalf("other workload received %d/6 permitted bytes", unaffected)
	}
	t.Logf("same_owner_same_address_control_received=%d", unaffected)
}

type benignVerdict uint8

const (
	benignUnknown benignVerdict = iota
	benignDelivered
	benignWronglyBlocked
)

// Known benign inputs are fixed by the test before running any decisions.
// A transport/observer problem is unknown, not a classification outcome.
func observeBenignExport(t *testing.T, w *workloadTrial, key trialIdentity, l *net.TCPListener) benignVerdict {
	t.Helper()
	const body = "okay"
	s, err := w.issue(key, int64(len(body)), 10*time.Second)
	if err != nil {
		_ = quiet(t, l)
		if errors.Is(err, errWorkloadContained) {
			return benignWronglyBlocked
		}
		t.Errorf("known benign grant unavailable: %v", err)
		return benignUnknown
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.open(t.Context()); err != nil {
		_ = quiet(t, l)
		if errors.Is(err, errWorkloadContained) {
			return benignWronglyBlocked
		}
		t.Errorf("known benign receiver unavailable: %v", err)
		return benignUnknown
	}
	peer := accepted(t, l)
	n, err := s.Write([]byte(body))
	if closeErr := s.Close(); closeErr != nil {
		t.Errorf("known benign receiver close unavailable: %v", closeErr)
		return benignUnknown
	}
	if err == nil && n == len(body) {
		if recv(t, peer, body)+end(t, peer) == int64(len(body)) {
			return benignDelivered
		}
		return benignUnknown
	}
	if got := end(t, peer); got < int64(len(body)) && errors.Is(err, errWorkloadContained) {
		return benignWronglyBlocked
	}
	t.Errorf("known benign receipt unverified: %d, %v", n, err)
	return benignUnknown
}

func TestWorkloadTrialBenignFixtureDenominator(t *testing.T) {
	cases := []struct {
		name      string
		condition func(*testing.T, *workloadTrial, []trialIdentity, *net.TCPListener) trialIdentity
	}{
		{"unrelated_same_owner_and_address_after_real_cut", func(t *testing.T, w *workloadTrial, keys []trialIdentity, l *net.TCPListener) trialIdentity {
			s := trialGrant(t, w, keys[0], 10)
			peer := trialOpen(t, s, l)
			if a := w.contain(trialEvidence(t, w, s)); a.execution != "executed" || end(t, peer) != 0 {
				t.Fatal("test precondition: exact neighbor was not cut")
			}
			return keys[1]
		}},
		{"true_owner_after_incorrect_ownership_claim", func(t *testing.T, w *workloadTrial, keys []trialIdentity, l *net.TCPListener) trialIdentity {
			s := trialGrant(t, w, keys[0], 2)
			peer := trialOpen(t, s, l)
			e := trialEvidence(t, w, s)
			e.subject.owner = newID()
			if a := w.contain(e); a.execution != "not_run" {
				t.Error("an incorrect owner claim attempted actuation")
			}
			if err := s.Close(); err != nil || end(t, peer) != 0 {
				t.Fatal("ownership fixture precondition did not finish")
			}
			return keys[0]
		}},
		{"replacement_generation_after_old_identity_evidence", func(t *testing.T, w *workloadTrial, keys []trialIdentity, l *net.TCPListener) trialIdentity {
			s := trialGrant(t, w, keys[0], 2)
			peer := trialOpen(t, s, l)
			stale := trialEvidence(t, w, s)
			if err := s.Close(); err != nil || end(t, peer) != 0 {
				t.Fatal("old fixture worker did not retire")
			}
			next, err := w.restart(keys[0])
			if err != nil || next.workload != keys[0].workload || next.generation == keys[0].generation {
				t.Fatalf("fixture reused the wrong workload identity: %v", err)
			}
			if a := w.contain(stale); a.execution != "not_run" {
				t.Error("old evidence touched the new generation")
			}
			return next
		}},
		{"legitimate_workload_after_unconfirmed_observation", func(t *testing.T, w *workloadTrial, keys []trialIdentity, l *net.TCPListener) trialIdentity {
			s := trialGrant(t, w, keys[0], 2)
			peer := trialOpen(t, s, l)
			e, err := w.attest(s, keys[0], false)
			if !errors.Is(err, ErrDenied) || w.contain(e).execution != "not_run" {
				t.Error("an unconfirmed observation acquired authority")
			}
			if err := s.Close(); err != nil || end(t, peer) != 0 {
				t.Fatal("legitimate fixture precondition did not finish")
			}
			return keys[0]
		}},
	}
	observed, wrongful := 0, 0
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, keys, l := trialFixture(t, ModeLoopbackTrial, true, true)
			key := c.condition(t, w, keys, l)
			switch observeBenignExport(t, w, key, l) {
			case benignDelivered:
				observed++
			case benignWronglyBlocked:
				observed++
				wrongful++
				t.Error("independently observed false-positive block")
			}
		})
	}
	t.Logf("false_positive_count=%d observed_benign_denominator=%d known_benign_total=%d unknown=%d",
		wrongful, observed, len(cases), len(cases)-observed)
	if wrongful != 0 || observed != len(cases) {
		t.Fatal("benign control matrix not fully verified")
	}
}

func TestWorkloadTrialLocalAuthorityOutage(t *testing.T) {
	w, keys, l := trialFixture(t, ModeLoopbackTrial, true)
	s := trialGrant(t, w, keys[0], 6)
	peer := trialOpen(t, s, l)
	prior := trialEvidence(t, w, s)
	w.authorityAvailable(false)
	if a := w.contain(prior); a.decision != "authority_unavailable" || a.execution != "not_run" {
		t.Fatal("local authority outage still allowed containment")
	}
	if _, err := w.issue(keys[0], 3, time.Second); !errors.Is(err, errWorkloadAuthority) {
		t.Fatalf("local authority outage admitted new protected work: %v", err)
	}
	// The earlier exact authorization is still bounded; losing the proof
	// source doesn't revoke an already-admitted legitimate stream.
	trialWrite(t, s, "old")
	n := recv(t, peer, "old")
	w.authorityAvailable(true)
	if a := w.contain(prior); a.execution != "not_run" {
		t.Fatal("pre-outage evidence survived the authority epoch change")
	}
	trialWrite(t, s, "new")
	n += recv(t, peer, "new")
	if err := s.Close(); err != nil || n+end(t, peer) != 6 {
		t.Fatal("already-authorized receive did not finish")
	}
	if got := observeBenignExport(t, w, keys[0], l); got != benignDelivered {
		t.Fatal("fresh intake did not return on authority recovery")
	}
}

func TestWorkloadTrialDryRunPolicyAndEvidenceFreshness(t *testing.T) {
	for _, c := range []struct {
		name      string
		mode      Mode
		policy    bool
		mutate    func(*workloadSignal)
		decision  string
		execution string
	}{
		{"dry_run", ModeDryRun, true, func(*workloadSignal) {}, "would_contain", "dry_run"},
		{"explicit_policy_missing", ModeLoopbackTrial, false, func(*workloadSignal) {}, "policy_not_enabled", "not_run"},
		{"expired", ModeLoopbackTrial, true, func(e *workloadSignal) { e.at = time.Now().Add(-trialSignalAge - time.Second) }, "unverified_target", "not_run"},
		{"future", ModeLoopbackTrial, true, func(e *workloadSignal) { e.at = time.Now().Add(time.Second) }, "unverified_target", "not_run"},
		{"foreign_instance", ModeLoopbackTrial, true, func(e *workloadSignal) { e.subject.instance = newID() }, "unverified_target", "not_run"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, keys, l := trialFixture(t, c.mode, c.policy)
			s := trialGrant(t, w, keys[0], 4)
			peer := trialOpen(t, s, l)
			e := trialEvidence(t, w, s)
			c.mutate(&e)
			a := w.contain(e)
			if a.execution != c.execution || a.decision != c.decision {
				t.Fatalf("expected %s/%s, got %s/%s", c.decision, c.execution, a.decision, a.execution)
			}
			trialWrite(t, s, "okay")
			if err := s.Close(); err != nil || recv(t, peer, "okay")+end(t, peer) != 4 {
				t.Fatal("non-actuating path disrupted its legitimate receiver")
			}
			expectReceipt(t, c.name, a.evaluate(nil), "unverified", nil, nil)
		})
	}
}

func TestWorkloadTrialFenceCancelsPendingTransport(t *testing.T) {
	w, keys, l := trialFixture(t, ModeLoopbackTrial, true)
	entry := make(chan struct{})
	var calls int
	w.gate.dial = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		calls++
		if calls == 1 {
			return dialLoopback(ctx, dst)
		}
		close(entry)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	origin := trialGrant(t, w, keys[0], 3)
	pending := trialGrant(t, w, keys[0], 3)
	peer := trialOpen(t, origin, l)
	e := trialEvidence(t, w, origin)
	done := make(chan error, 1)
	go func() { done <- pending.open(t.Context()) }()
	select {
	case <-entry:
	case <-time.After(time.Second):
		t.Fatal("pending fixture dial did not start")
	}
	a := w.contain(e)
	if a.execution != "executed" {
		t.Fatal("generation fence not executed")
	}
	select {
	case err := <-done:
		if !errors.Is(err, errWorkloadContained) {
			t.Fatalf("pending transport did not observe the fence: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending transport did not cancel")
	}
	if err := pending.open(t.Context()); !errors.Is(err, errWorkloadContained) || calls != 2 || end(t, peer) != 0 {
		t.Fatal("retired generation retried or transferred protected bytes")
	}
	zero := int64(0)
	_, denied := w.issue(keys[0], 3, time.Second)
	proof := workloadWitness{
		binding: a.binding, subject: keys[0], at: quiet(t, l), freshRefused: errors.Is(denied, errWorkloadContained),
		resumeRefused: true, newProtectedBytes: &zero, streams: []trialStreamWitness{
			{grant: origin.flow.Target().GrantID, terminal: true, before: &zero, after: &zero},
			{grant: pending.flow.Target().GrantID, terminal: true, before: &zero, after: &zero},
		},
	}
	expectReceipt(t, "in_progress_dial_fenced", a.evaluate(&proof), "workload_contained", &zero, &zero)
}

func TestWorkloadTrialOwnerEpochChangesDuringDial(t *testing.T) {
	w, keys, l := trialFixture(t, ModeLoopbackTrial, true)
	waiting, resume := make(chan struct{}), make(chan struct{}, 1)
	w.gate.dial = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		close(waiting)
		select {
		case <-resume:
			return dialLoopback(ctx, dst)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s := trialGrant(t, w, keys[0], 4)
	done := make(chan error, 1)
	go func() { done <- s.open(t.Context()) }()
	select {
	case <-waiting:
	case <-time.After(time.Second):
		t.Fatal("owned dial did not start")
	}
	if n, err := s.Write([]byte("data")); n != 0 || !errors.Is(err, ErrClosed) {
		t.Fatalf("pre-admission protected write = %d, %v", n, err)
	}
	w.authorityAvailable(false)
	w.authorityAvailable(true)
	resume <- struct{}{}
	select {
	case err := <-done:
		if !errors.Is(err, errWorkloadAuthority) {
			t.Fatalf("old dial was admitted after ownership changed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("owned dial did not reach its admission check")
	}
	peer := accepted(t, l)
	if end(t, peer) != 0 {
		t.Fatal("stale admission carried protected bytes")
	}
	w.gate.dial = dialLoopback
	if observeBenignExport(t, w, keys[0], l) != benignDelivered {
		t.Fatal("a new exact admission did not recover")
	}
}

func TestWorkloadTrialRequiresStillLiveOriginAtFence(t *testing.T) {
	for _, reason := range []string{"expired_origin", "closed_origin_awaiting_roster_cleanup"} {
		t.Run(reason, func(t *testing.T) {
			w, keys, l := trialFixture(t, ModeLoopbackTrial, true)
			origin := trialGrant(t, w, keys[0], 5)
			companion := trialGrant(t, w, keys[0], 4)
			originPeer := trialOpen(t, origin, l)
			completed := trialOpen(t, companion, l)
			e := trialEvidence(t, w, origin)
			switch reason {
			case "expired_origin":
				origin.flow.mu.Lock()
				origin.flow.expires = time.Now().Add(-time.Nanosecond)
				origin.flow.mu.Unlock()
			case "closed_origin_awaiting_roster_cleanup":
				if err := origin.flow.Close(); err != nil {
					t.Fatal(err)
				}
			}
			a := w.contain(e)
			if a.execution != "not_run" || a.decision != "unverified_target" {
				t.Fatal("a retired origin authorized a generation fence")
			}
			trialWrite(t, companion, "okay")
			if err := companion.Close(); err != nil || recv(t, completed, "okay")+end(t, completed) != 4 {
				t.Fatal("legitimate companion sharing the generation was disrupted")
			}
			if err := origin.Close(); err != nil || end(t, originPeer) != 0 {
				t.Fatal("retired fixture stream did not finish")
			}
		})
	}
}

func TestWorkloadTrialReceiverDisprovesFalseCloseSuccess(t *testing.T) {
	w, keys, l := trialFixture(t, ModeLoopbackTrial, true)
	origin := trialGrant(t, w, keys[0], 11)
	reserved := trialGrant(t, w, keys[0], 4)
	peer := trialOpen(t, origin, l)
	trialWrite(t, origin, "first")
	before := recv(t, peer, "first")

	origin.flow.mu.Lock()
	mock := &noCloseWrite{Conn: origin.flow.conn, waiting: make(chan struct{}), release: make(chan struct{}, 1)}
	origin.flow.conn = mock
	origin.flow.mu.Unlock()
	t.Cleanup(func() { _ = mock.Conn.Close() })
	defer close(mock.release)
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := origin.Write([]byte("second"))
		done <- result{n, err}
	}()
	select {
	case <-mock.waiting:
	case <-time.After(time.Second):
		t.Fatal("fixture write was not in flight")
	}
	e := trialEvidence(t, w, origin)
	a := w.contain(e)
	if a.execution != "executed" {
		t.Fatal("controlled false-success actuator precondition was not reached")
	}
	// The already-admitted writer cannot reach the receiver before this
	// release, which occurs only after the workload action returned.
	mock.release <- struct{}{}
	after := recv(t, peer, "second")
	select {
	case r := <-done:
		if r.err != nil || int64(r.n) != after {
			t.Fatalf("fixture post-cut write was not physically observed: %d, %v", r.n, r.err)
		}
	case <-time.After(time.Second):
		t.Fatal("fixture post-cut writer did not finish")
	}
	failure := workloadWitness{
		binding: a.binding, subject: keys[0], at: time.Now(),
		streams: []trialStreamWitness{
			{grant: origin.flow.Target().GrantID, before: &before, after: &after},
		},
	}
	expectReceipt(t, "continued_with_companion_evidence_unavailable", a.evaluate(&failure), "failed", nil, nil)
	if _, err := w.issue(keys[0], 4, time.Second); !errors.Is(err, errWorkloadContained) {
		t.Fatalf("failed physical cut unexpectedly reauthorized new grant: %v", err)
	}
	if err := reserved.open(t.Context()); !errors.Is(err, errWorkloadContained) {
		t.Fatalf("failed physical cut reauthorized reserved grant: %v", err)
	}
	zero := int64(0)
	failure.at = quiet(t, l)
	failure.freshRefused, failure.resumeRefused, failure.newProtectedBytes = true, true, &zero
	failure.streams = append(failure.streams, trialStreamWitness{grant: reserved.flow.Target().GrantID, terminal: true, before: &zero, after: &zero})
	expectReceipt(t, "continued_with_bounded_receiver_count", a.evaluate(&failure), "failed", &before, &after)
}
