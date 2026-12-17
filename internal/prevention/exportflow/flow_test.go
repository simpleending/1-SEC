package exportflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func listened(t *testing.T) (*net.TCPListener, netip.AddrPort) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("open isolated receiver: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	addr := l.Addr().(*net.TCPAddr).AddrPort()
	return l, netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

func accepted(t *testing.T, l *net.TCPListener) *net.TCPConn {
	t.Helper()
	if err := l.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	c, err := l.AcceptTCP()
	if err != nil {
		t.Fatalf("accept exact receiver flow: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func quiet(t *testing.T, l *net.TCPListener) time.Time {
	t.Helper()
	if err := l.SetDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	c, err := l.AcceptTCP()
	if c != nil {
		_ = c.Close()
		t.Fatal("a denied attempt reached its isolated receiver")
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Fatalf("independent no-stream watch failed: %v", err)
	}
	return time.Now()
}

func transfer(t *testing.T, g *Gateway, s Scope, n int64) *Flow {
	t.Helper()
	f, err := g.Issue(s, n, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func config(t *testing.T, m Mode, allowed ...Scope) *Gateway {
	t.Helper()
	g, err := New(m, allowed)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func recv(t *testing.T, c *net.TCPConn, expected string) int64 {
	t.Helper()
	b := make([]byte, len(expected))
	n, err := io.ReadFull(c, b)
	if err != nil || string(b) != expected {
		t.Fatalf("isolated receiver captured %d/%d expected fixture bytes: %v", n, len(expected), err)
	}
	return int64(n)
}

func end(t *testing.T, c *net.TCPConn) int64 {
	t.Helper()
	n, err := io.Copy(io.Discard, io.LimitReader(c, maxBytes+1))
	if err != nil || n > maxBytes {
		t.Fatalf("isolated receiver did not observe a bounded EOF: %v", err)
	}
	return n
}

func write(t *testing.T, f *Flow, payload string) {
	t.Helper()
	if n, err := f.Write([]byte(payload)); n != len(payload) || err != nil {
		t.Fatalf("synthetic write = %d, %v", n, err)
	}
}

func open(t *testing.T, f *Flow) Action {
	t.Helper()
	a, err := f.Open(t.Context(), f.Target())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func proof(a Action, state ReceiptState, n *int64, retry bool) Receipt {
	return Receipt{Binding: a.Binding(), ObservedAt: time.Now(), State: state, ProtectedBytes: n, ResumeRefused: retry}
}

func inspect(t *testing.T, label string, a Action, r *Receipt, execution, effect string, bytes *int64) Outcome {
	t.Helper()
	got := a.Evaluate(r)
	if got.Execution != execution || got.Effect != effect || got.Binding != a.Binding() {
		t.Fatalf("%s: execution=%s effect=%s", label, got.Execution, got.Effect)
	}
	if (bytes == nil) != (got.ProtectedBytes == nil) ||
		(bytes != nil && (*bytes != *got.ProtectedBytes || bytes == got.ProtectedBytes)) {
		t.Fatalf("%s: wrong independently observed byte count", label)
	}
	if effect == "unverified" || effect == "not_requested" {
		if got.SignalToEvidenceUS != nil {
			t.Fatalf("%s: unknown proof has elapsed effect time", label)
		}
	} else if got.SignalToEvidenceUS == nil || *got.SignalToEvidenceUS < 0 {
		t.Fatalf("%s: no independent evidence time", label)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	object := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &object); err != nil || len(object) != 9 {
		t.Fatal("receipt projection contains an unexpected field")
	}
	for _, key := range []string{"instance_id", "grant_id", "alert_id", "action_id"} {
		if !token.Match(object[key]) {
			t.Fatalf("receipt %s isn't opaque", key)
		}
	}
	if strings.Contains(string(b), "private-marker") || strings.Contains(string(b), "127.0.0.1") {
		t.Fatal("receipt exposed transport or protected data")
	}
	t.Logf("%s: %s", label, b)
	return got
}

var token = regexp.MustCompile("^\"[0-9a-f]{32}\"$")

func TestExportFlowRejectsWrongTupleBeforeProtectedBytes(t *testing.T) {
	l, addr := listened(t)
	other, otherAddr := listened(t)
	scope := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	otherScope := Scope{IdentityID: newID(), ResourceID: newID(), Destination: otherAddr}
	g := config(t, ModeLoopbackTrial, scope, otherScope)
	const payload = "private-marker: permitted controls"
	f := transfer(t, g, scope, int64(len(payload)))
	mixed := Scope{IdentityID: scope.IdentityID, ResourceID: otherScope.ResourceID, Destination: otherAddr}
	if _, err := g.Issue(mixed, 8, time.Second); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-rule grant accepted: %v", err)
	}
	for _, point := range []struct {
		name   string
		mutate func(*Target)
		rx     *net.TCPListener
	}{
		{"wrong_identity", func(q *Target) { q.Scope.IdentityID = otherScope.IdentityID }, l},
		{"wrong_resource", func(q *Target) { q.Scope.ResourceID = otherScope.ResourceID }, l},
		{"wrong_destination", func(q *Target) { q.Scope.Destination = otherAddr }, other},
	} {
		t.Run(point.name, func(t *testing.T) {
			wrong := f.Target()
			point.mutate(&wrong)
			a, err := f.Open(t.Context(), wrong)
			if !errors.Is(err, ErrDenied) {
				t.Fatalf("wrong tuple = %v", err)
			}
			if n, err := f.Write([]byte(payload)); n != 0 || !errors.Is(err, ErrClosed) {
				t.Fatalf("wrong tuple left a stream open: %d, %v", n, err)
			}
			zero := int64(0)
			w := proof(a, NoStream, &zero, false)
			w.ObservedAt = quiet(t, point.rx)
			if point.rx != l {
				_ = quiet(t, l)
			}
			inspect(t, "denied", a, &w, "not_run", "blocked_before_data", &zero)
		})
	}

	a := open(t, f)
	peer := accepted(t, l)
	write(t, f, payload)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	got := end(t, peer)
	if got != int64(len(payload)) {
		t.Fatalf("permitted receiver saw %d/%d bytes", got, len(payload))
	}
	w := proof(a, ReceiverEnded, &got, false)
	inspect(t, "same_destination_permitted", a, &w, "not_run", "delivered", &got)
}

func TestExportFlowStopsOneConnectionAndRefusesResume(t *testing.T) {
	l, addr := listened(t)
	aScope := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	bScope := Scope{IdentityID: newID(), ResourceID: aScope.ResourceID, Destination: addr}
	g := config(t, ModeLoopbackTrial, aScope, bScope)
	first := transfer(t, g, aScope, 30)
	second := transfer(t, g, bScope, 6)
	_ = open(t, first)
	firstPeer := accepted(t, l)
	allow := open(t, second)
	secondPeer := accepted(t, l)
	if firstPeer.RemoteAddr().(*net.TCPAddr).AddrPort().Addr() !=
		secondPeer.RemoteAddr().(*net.TCPAddr).AddrPort().Addr() {
		t.Fatal("unrelated permitted user did not share the source address")
	}

	foreign := first.Interrupt(second.Target()).Evaluate(nil)
	if foreign.Decision != "target_mismatch" || foreign.Execution != "not_run" {
		t.Fatal("wrong grant could touch a shared-address stream")
	}
	write(t, first, "hello")
	count := recv(t, firstPeer, "hello")
	cut := first.Interrupt(first.Target())
	inspect(t, "executed_not_proved", cut, nil, "executed", "unverified", nil)
	if _, err := first.Open(t.Context(), first.Target()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked grant did not refuse resume: %v", err)
	}
	if _, err := second.Open(t.Context(), first.Target()); !errors.Is(err, ErrDenied) {
		t.Fatalf("retry migrated to an unrelated flow: %v", err)
	}
	if n, err := first.Write([]byte("private-marker")); n != 0 || !errors.Is(err, ErrRevoked) {
		t.Fatalf("late protected write = %d, %v", n, err)
	}
	count += end(t, firstPeer)
	if count != 5 {
		t.Fatalf("exact receiver saw %d bytes at interruption, not 5", count)
	}
	w := proof(cut, ReceiverEnded, &count, true)
	incomplete := w
	incomplete.ProtectedBytes = nil
	inspect(t, "receiver_count_unknown", cut, &incomplete, "executed", "unverified", nil)
	inspect(t, "interrupt_and_retry_refused", cut, &w, "executed", "interrupted", &count)
	for _, name := range []string{"InstanceID", "GrantID", "AlertID", "ActionID", "stale_clock", "missing_retry"} {
		bad := w
		switch name {
		case "InstanceID":
			bad.Binding.InstanceID = newID()
		case "GrantID":
			bad.Binding.GrantID = newID()
		case "AlertID":
			bad.Binding.AlertID = newID()
		case "ActionID":
			bad.Binding.ActionID = newID()
		case "stale_clock":
			bad.ObservedAt = cut.signalAt.Add(-time.Nanosecond)
		case "missing_retry":
			bad.ResumeRefused = false
		}
		if got := cut.Evaluate(&bad); got.Effect != "unverified" ||
			got.SignalToEvidenceUS != nil || (name != "missing_retry" && got.ProtectedBytes != nil) {
			t.Fatalf("mismatched evidence joined: %s", name)
		}
	}

	write(t, second, "public")
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	n := recv(t, secondPeer, "public") + end(t, secondPeer)
	other := proof(allow, ReceiverEnded, &n, false)
	inspect(t, "same_ip_unaffected", allow, &other, "not_run", "delivered", &n)
}

type noCloseWrite struct {
	net.Conn
	waiting chan struct{}
	release chan struct{}
}

// A successful return is deliberately misleading in this test alone.
func (c *noCloseWrite) Close() error { return nil }
func (c *noCloseWrite) Write(p []byte) (int, error) {
	close(c.waiting)
	<-c.release
	return c.Conn.Write(p)
}

func TestExportFlowDistinguishesExecutedFromContinuingDelivery(t *testing.T) {
	l, addr := listened(t)
	s := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	f := transfer(t, config(t, ModeLoopbackTrial, s), s, 11)
	_ = open(t, f)
	peer := accepted(t, l)
	write(t, f, "first")
	n := recv(t, peer, "first")

	f.mu.Lock()
	mock := &noCloseWrite{Conn: f.conn, waiting: make(chan struct{}), release: make(chan struct{}, 1)}
	f.conn = mock
	f.mu.Unlock()
	t.Cleanup(func() { _ = mock.Conn.Close() })
	done := make(chan error, 1)
	defer close(mock.release)
	go func() {
		m, err := f.Write([]byte("second"))
		if err == nil && m != 6 {
			err = fmt.Errorf("short fixture write: %d", m)
		}
		done <- err
	}()
	select {
	case <-mock.waiting:
	case <-time.After(time.Second):
		t.Fatal("no in-flight write at the cut boundary")
	}
	cut := f.Interrupt(f.Target())
	// Only release the pre-admitted write after the executor acknowledges.
	mock.release <- struct{}{}
	n += recv(t, peer, "second")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight writer did not finish")
	}

	if _, err := f.Open(t.Context(), f.Target()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("false close success did not refuse resume: %v", err)
	}
	w := proof(cut, PostActionDelivery, &n, true)
	inspect(t, "executor_returned_success_but_delivery_continued", cut, &w, "executed", "failed", &n)
	missing := w
	missing.ProtectedBytes = nil
	inspect(t, "continuing_delivery_with_count_unknown", cut, &missing, "executed", "failed", nil)
	zero := int64(0)
	impossible := w
	impossible.ProtectedBytes = &zero
	inspect(t, "contradictory_zero_is_not_proof", cut, &impossible, "executed", "unverified", nil)
}

func TestExportFlowDryRunAndOutages(t *testing.T) {
	l, addr := listened(t)
	s := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	if _, err := config(t, ModeDryRun).Issue(s, 1, time.Second); !errors.Is(err, ErrDenied) {
		t.Fatalf("absent policy should not issue a grant: %v", err)
	}
	if _, err := New(ModeLoopbackTrial, []Scope{{IdentityID: s.IdentityID, ResourceID: s.ResourceID,
		Destination: netip.MustParseAddrPort("192.0.2.1:25")}}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("non-loopback configuration did not fail closed: %v", err)
	}

	outage := config(t, ModeLoopbackTrial, s)
	calls := 0
	outage.dial = func(context.Context, netip.AddrPort) (net.Conn, error) {
		calls++
		return nil, errors.New("private-marker: fixture-only dial failure")
	}
	failed := transfer(t, outage, s, 6)
	unavailable, err := failed.Open(t.Context(), failed.Target())
	if !errors.Is(err, ErrTransport) || strings.Contains(err.Error(), "private-marker") {
		t.Fatalf("ungeneric outage error: %v", err)
	}
	if _, err := failed.Open(t.Context(), failed.Target()); !errors.Is(err, ErrUsed) || calls != 1 {
		t.Fatalf("uncertain transport retried or fell back: %v, %d", err, calls)
	}
	_ = quiet(t, l)
	inspect(t, "outage_no_fallback_count_unknown", unavailable, nil, "not_run", "unverified", nil)

	g := config(t, ModeDryRun, s)
	f := transfer(t, g, s, 6)
	allow := open(t, f)
	peer := accepted(t, l)
	write(t, f, "one")
	n := recv(t, peer, "one")
	dry := f.Interrupt(f.Target())
	inspect(t, "dry_run_did_not_actuate", dry, nil, "dry_run", "not_requested", nil)
	write(t, f, "two")
	n += recv(t, peer, "two")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	n += end(t, peer)
	w := proof(allow, ReceiverEnded, &n, false)
	inspect(t, "dry_run_permitted_delivery", allow, &w, "not_run", "delivered", &n)
}

func TestExportFlowEarlyRevocationAndExpiry(t *testing.T) {
	l, addr := listened(t)
	s := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	g := config(t, ModeLoopbackTrial, s)
	f := transfer(t, g, s, 3)
	before := f.Interrupt(f.Target())
	if _, err := f.Open(t.Context(), f.Target()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("preempted grant tried to connect: %v", err)
	}
	zero := int64(0)
	w := proof(before, NoStream, &zero, true)
	w.ObservedAt = quiet(t, l)
	inspect(t, "revoked_before_first_protected_byte", before, &w, "executed", "blocked_before_data", &zero)

	stale := transfer(t, g, s, 3)
	stale.expires = time.Now().Add(-time.Second)
	if _, err := stale.Open(t.Context(), stale.Target()); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired grant opened a stream: %v", err)
	}
	_ = quiet(t, l)

	bound := transfer(t, g, s, 3)
	_ = open(t, bound)
	peer := accepted(t, l)
	if n, err := bound.Write([]byte("four")); n != 0 || !errors.Is(err, ErrSize) {
		t.Fatalf("byte allowance overflow: %d, %v", n, err)
	}
	write(t, bound, "one")
	if err := bound.Close(); err != nil {
		t.Fatal(err)
	}
	if recv(t, peer, "one")+end(t, peer) != 3 {
		t.Fatal("over-allowance bytes crossed the transport")
	}
}

func TestExportFlowCutCancelsInFlightDial(t *testing.T) {
	l, addr := listened(t)
	s := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	g := config(t, ModeLoopbackTrial, s)
	started := make(chan struct{})
	g.dial = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	f := transfer(t, g, s, 5)
	done := make(chan error, 1)
	go func() {
		_, err := f.Open(t.Context(), f.Target())
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("fixture did not enter the cancelable dial")
	}
	a := f.Interrupt(f.Target())
	select {
	case err := <-done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("revocation lost the in-flight dial: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the adapter did not return after canceling the dial")
	}
	if _, err := f.Open(t.Context(), f.Target()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("outdated grant could resume: %v", err)
	}
	zero := int64(0)
	w := proof(a, NoStream, &zero, true)
	w.ObservedAt = quiet(t, l)
	inspect(t, "revoked_while_dialing", a, &w, "executed", "blocked_before_data", &zero)
}

func TestExportFlowAliasesShareTheClaimAndRevocation(t *testing.T) {
	var empty Flow
	if empty.Target() != (Target{}) || empty.Close() != nil || empty.Interrupt(Target{}).Evaluate(nil).Effect != "not_requested" {
		t.Fatal("zero-value handle did not remain inert")
	}
	if _, err := empty.Open(t.Context(), Target{}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("zero-value handle opened: %v", err)
	}
	if n, err := empty.Write([]byte("one")); n != 0 || !errors.Is(err, ErrClosed) {
		t.Fatalf("zero-value handle wrote: %d, %v", n, err)
	}

	l, addr := listened(t)
	s := Scope{IdentityID: newID(), ResourceID: newID(), Destination: addr}
	f := transfer(t, config(t, ModeLoopbackTrial, s), s, 9)
	alias := *f
	t.Cleanup(func() { _ = alias.Close() })
	_ = open(t, f)
	peer := accepted(t, l)
	if _, err := alias.Open(t.Context(), alias.Target()); !errors.Is(err, ErrUsed) {
		t.Fatalf("same-grant handle copy admitted a second connection: %v", err)
	}
	write(t, f, "one")
	n := recv(t, peer, "one")
	cut := alias.Interrupt(alias.Target())
	if _, err := f.Open(t.Context(), f.Target()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("other handle did not see valid revocation: %v", err)
	}
	if n, err := f.Write([]byte("two")); n != 0 || !errors.Is(err, ErrRevoked) {
		t.Fatalf("other handle kept writing: %d, %v", n, err)
	}
	n += end(t, peer)
	w := proof(cut, ReceiverEnded, &n, true)
	out := inspect(t, "handle_copy_cannot_fork_grant", cut, &w, "executed", "interrupted", &n)
	if out.GrantID != f.Target().GrantID || n != 3 {
		t.Fatal("value-copy check did not observe the original exact stream")
	}
}
