package dashboardauthority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDashboardReadPipeCanonicalRequestOnly(t *testing.T) {
	id := strings.Repeat("3", 64)
	frame := func(seq any, purpose any, phase string) string {
		raw, _ := json.Marshal([]any{readPipeVersion, seq, id, purpose, phase})
		return string(raw)
	}
	exact := frame(1, FleetRead, "read")
	if q, ok := parseReadPipeRequest([]byte(exact), 1); !ok || q.permission != FleetRead || q.id != id || q.phase != "read" {
		t.Fatal("frozen Fleet read shape refused")
	}
	status := frame(2, ProviderStatusRead, "reply")
	if q, ok := parseReadPipeRequest([]byte(status), 2); !ok || q.permission != ProviderStatusRead || q.phase != "reply" {
		t.Fatal("frozen Provider status reply shape refused")
	}
	if q, ok := parseReadPipeRequest([]byte(frame(1, ProviderStatusRead, "status")), 1); !ok ||
		q.permission != ProviderStatusRead || q.phase != "status" {
		t.Fatal("exact optional status request refused")
	}
	for _, raw := range []string{
		"", exact + " ", " " + exact, exact + "\r", exact + "[]",
		frame(2, FleetRead, "read"), frame(1, "2", "read"), frame(1, FleetWrite, "read"), frame(1, FleetRead, "write"), frame(1, FleetRead, "status"),
		strings.Replace(exact, id, strings.Repeat("0", 64), 1),
		strings.TrimSuffix(exact, "]") + ",\"fixture-other-dataset\"]",
		"{\"version\":\"1sec-protected-read-v1\",\"sequence\":1,\"read\":\"fleet.alerts.read\"}",
	} {
		if _, ok := parseReadPipeRequest([]byte(raw), 1); ok {
			t.Fatal("noncanonical or wrong-purpose request accepted")
		}
	}
	if _, ok := parseReadPipeRequest(make([]byte, readPipeFrame), 1); ok {
		t.Fatal("overlong frame accepted")
	}
	if _, ok := parseReadPipeRequest([]byte(exact), readPipeRequests+1); ok {
		t.Fatal("exhausted channel reused")
	}
}

type readPipeRefusingBroker struct {
	*fixtureBroker
	afterMark bool
}

func (b *readPipeRefusingBroker) WithCurrent(ctx context.Context, want AccountClaim, mark func(AccountClaim) bool) bool {
	ok := b.fixtureBroker.WithCurrent(ctx, want, mark)
	return ok && !(b.afterMark && want.Permission == FleetRead)
}

func TestDashboardReadPipeDeniedIncludesNoLocator(t *testing.T) {
	e, plan, base := parentFixture(t)
	broker := &readPipeRefusingBroker{fixtureBroker: base}
	ctx := t.Context()
	p, err := New(ctx, e, plan, broker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Retire)
	broker.afterMark = true // misbehaving local broker; deny without data even if it called the marker
	q := readPipeRequest{seq: 1, id: strings.Repeat("3", 64), permission: FleetRead, phase: "reply"}
	got := readPipeReply(ctx, p.Lease(FleetRead), q)
	want, _ := json.Marshal([]any{readPipeVersion, q.seq, q.id, q.permission, q.phase, "denied", nil, 0})
	if string(got) != string(want)+"\n" {
		t.Fatal("a denied result carried data or became an unauthorized observation")
	}
}

type readPipeTestOutput struct{ bytes.Buffer }

func (*readPipeTestOutput) Close() error { return nil }

func TestDashboardReadPipeReplayDoesNotGrantAnotherObservation(t *testing.T) {
	e, plan, broker := parentFixture(t)
	ctx := t.Context()
	p, err := New(ctx, e, plan, broker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Retire)
	id := strings.Repeat("3", 64)
	request := func(seq uint64) string {
		b, _ := json.Marshal([]any{readPipeVersion, seq, id, FleetRead, "read"})
		return string(b) + "\n"
	}
	first, second := request(1), request(2)
	firstPipe := new(readPipeTestOutput)
	if err := p.ServeReadPipe(ctx, io.NopCloser(strings.NewReader(first+second)), firstPipe); !errors.Is(err, ErrReadPipe) {
		t.Fatal("fresh sequence reused an existing request ID")
	}
	reply := strings.TrimSuffix(firstPipe.String(), "\n")
	var fields []json.RawMessage
	if strings.Contains(reply, "\n") || json.Unmarshal([]byte(reply), &fields) != nil || len(fields) != 8 ||
		string(fields[5]) != "\"current\"" {
		t.Fatal("expected only the first confined response")
	}
	secondPipe := new(readPipeTestOutput)
	if err := p.ServeReadPipe(ctx, io.NopCloser(strings.NewReader(first)), secondPipe); !errors.Is(err, ErrReadPipe) ||
		secondPipe.Len() != 0 {
		t.Fatal("the retired pipe claim could be reused")
	}
}

type readPipeTrackedEnd struct {
	bytes.Buffer
	closed bool
}

func (p *readPipeTrackedEnd) Close() error { p.closed = true; return nil }

func TestDashboardReadPipePartialPairClosesSurvivingHandle(t *testing.T) {
	var p *Parent
	in, out := new(readPipeTrackedEnd), new(readPipeTrackedEnd)
	if !errors.Is(p.ServeReadPipe(t.Context(), in, nil), ErrReadPipe) || !in.closed ||
		!errors.Is(p.ServeReadPipe(t.Context(), nil, out), ErrReadPipe) || !out.closed {
		t.Fatal("an invalid anonymous pair retained an owned handle")
	}
}

func TestDashboardReadPipeIdleLeaseCutoff(t *testing.T) {
	e, plan, fixture := parentFixture(t)
	start := plan.Now()
	var clock atomic.Int64
	clock.Store(start.UnixNano())
	plan.Now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	parent, err := New(ctx, e, plan, fixture)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.Retire)
	from, childOutput := io.Pipe()
	defer childOutput.Close()
	childInput, to := io.Pipe()
	defer childInput.Close()

	// No peer traffic or wall-clock wait for enrollment. The idle session
	// starts near its exact fake-clock cutoff and must release before the
	// independent outer timeout; no platform socket is used.
	clock.Store(plan.ExpiresAt.Add(-50 * time.Millisecond).UnixNano())
	if err := parent.ServeReadPipe(ctx, from, to); !errors.Is(err, ErrReadPipe) || ctx.Err() != nil {
		t.Fatal("idle session waited for the parent runner rather than the residual lease cutoff")
	}
}

type blockedReadPipeOutput struct {
	entered, released chan struct{}
	once              sync.Once
}

func (p *blockedReadPipeOutput) Write(_ []byte) (int, error) {
	close(p.entered)
	<-p.released
	return 0, io.ErrClosedPipe
}
func (p *blockedReadPipeOutput) Close() error { p.once.Do(func() { close(p.released) }); return nil }

func TestDashboardReadPipeRetirementWhileChildStopsReading(t *testing.T) {
	e, plan, fixture := parentFixture(t)
	parent, err := New(t.Context(), e, plan, fixture)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.Retire)
	q, _ := json.Marshal([]any{readPipeVersion, 1, strings.Repeat("4", 64), FleetRead, "read"})
	peer := &blockedReadPipeOutput{entered: make(chan struct{}), released: make(chan struct{})}
	defer peer.Close()
	done := make(chan error, 1)
	go func() {
		done <- parent.ServeReadPipe(t.Context(), io.NopCloser(bytes.NewReader(append(q, '\n'))), peer)
	}()
	awaitParentFixture(t, peer.entered)
	retired := make(chan struct{})
	go func() { parent.Retire(); close(retired) }()
	awaitParentFixture(t, retired)
	select {
	case err := <-done:
		if !errors.Is(err, ErrReadPipe) {
			t.Fatal("blocked write reported delivery")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("retired channel failed to cancel blocked output")
	}
}
