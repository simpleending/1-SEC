package exportflow_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/prevention/exportflow"
)

func ref(n byte) exportflow.ID { return exportflow.ID{n} }

type exportAppFixture struct {
	host      *exportflow.RelyingExportHost
	app, peer exportflow.RelyingExporter
	response  exportflow.ExportResponse
	observer  exportflow.ExportObserver
}

func setupRelyingExport(t *testing.T, mode exportflow.Mode) exportAppFixture {
	t.Helper()
	host, response, observer, err := exportflow.NewRelyingExportHost(mode, []exportflow.RelyingExportRule{
		{Workload: ref(1), Identity: ref(2), Resource: ref(3), MayContain: true},
		{Workload: ref(4), Identity: ref(2), Resource: ref(3), MayContain: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	app, err := host.EnrollApp(ref(1), ref(2), ref(3))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := host.EnrollApp(ref(4), ref(2), ref(3))
	if err != nil {
		t.Fatal(err)
	}
	return exportAppFixture{host, app, peer, response, observer}
}

func reserve(t *testing.T, a exportflow.RelyingExporter, body string) exportflow.PreparedExport {
	t.Helper()
	g, err := a.Prepare(body, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

func open(t *testing.T, o exportflow.ExportObserver, g exportflow.PreparedExport) io.Reader {
	t.Helper()
	if err := g.Open(t.Context()); err != nil {
		t.Fatal(err)
	}
	r, err := o.Reader(g)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func transfer(t *testing.T, g exportflow.PreparedExport, r io.Reader, text string) int64 {
	t.Helper()
	type writeResult struct {
		n   int
		err error
	}
	wrote := make(chan writeResult, 1)
	go func() {
		n, err := g.WriteNext(len(text))
		wrote <- writeResult{n, err}
	}()
	got := make([]byte, len(text))
	n, err := io.ReadFull(r, got)
	w := <-wrote
	if w.err != nil || w.n != len(text) || err != nil || string(got) != text {
		t.Fatal("independent local receiver did not read the exact approved bytes")
	}
	return int64(n)
}

func requireEnd(t *testing.T, r io.Reader) {
	t.Helper()
	var next [1]byte
	if n, err := r.Read(next[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("receiver did not observe a clean end without a later byte")
	}
}

func TestRelyingExportFirstByteAndExactStreamCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setupRelyingExport(t, exportflow.ModeLoopbackTrial)
		if _, err := f.host.EnrollApp(ref(1), ref(9), ref(3)); !errors.Is(err, exportflow.ErrDenied) {
			t.Fatal("wrong identity enrolled an app")
		}
		if _, err := f.host.EnrollApp(ref(1), ref(2), ref(9)); !errors.Is(err, exportflow.ErrDenied) {
			t.Fatal("wrong resource enrolled an app")
		}
		var claim exportflow.RelyingExporter
		if _, err := claim.Prepare("example", time.Second); !errors.Is(err, exportflow.ErrDenied) {
			t.Fatal("an unissued caller created a protected export")
		}
		stream := reserve(t, f.app, "approved body")
		neverOpened := reserve(t, f.app, "reserved")
		if _, err := f.observer.Reader(stream); !errors.Is(err, exportflow.ErrClosed) {
			t.Fatal("pre-open caller reached a receiving stream")
		}
		if n, err := stream.WriteNext(1); n != 0 || !errors.Is(err, exportflow.ErrClosed) {
			t.Fatal("protected byte was handed off before admission")
		}
		reader := open(t, f.observer, stream)
		before := transfer(t, stream, reader, "approved")
		time.Sleep(time.Nanosecond) // Virtual clock: the verified read precedes the cut.
		sibling := reserve(t, f.app, "okay")
		cut := f.response.CutStream(stream)
		unverified := cut.Report()
		if unverified.Decision != "revoked" || unverified.Execution != "executed" || unverified.Effect != "unverified" ||
			unverified.ProtectedBytes != nil || unverified.GrantID != stream.GrantID() {
			t.Fatal("writer execution was mistaken for receiver evidence")
		}
		requireEnd(t, reader)
		resumed := stream.Open(t.Context())
		if !errors.Is(resumed, exportflow.ErrRevoked) {
			t.Fatal("resume of the exact stopped grant was not denied")
		}
		if n, err := stream.WriteNext(4); n != 0 || !errors.Is(err, exportflow.ErrRevoked) {
			t.Fatal("later chunks were not refused under the cut grant")
		}
		time.Sleep(time.Nanosecond) // Virtual clock: capture a readback strictly after the refusal.
		r := exportflow.Receipt{Binding: unverified.Binding, ObservedAt: time.Now(), State: exportflow.ReceiverEnded,
			ProtectedBytes: &before, ResumeRefused: errors.Is(resumed, exportflow.ErrRevoked)}
		if o := f.observer.CheckStream(cut, stream, r); o.Effect != "interrupted" ||
			o.ProtectedBytes == nil || *o.ProtectedBytes != before {
			t.Fatal("exact receiver readback did not prove positive partial delivery")
		}
		unbound := exportflow.ExportObserver{}
		if o := unbound.CheckStream(cut, stream, r); o.Effect != "unverified" || o.ProtectedBytes != nil {
			t.Fatal("an unbound receipt asserted effect")
		}
		if o := f.observer.CheckStream(cut, sibling, r); o.Effect != "unverified" {
			t.Fatal("observer joined proof from the wrong stream")
		}
		inaccurate := r
		tooMany := before + 1
		inaccurate.ProtectedBytes = &tooMany
		if o := f.observer.CheckStream(cut, stream, inaccurate); o.Effect != "unverified" || o.ProtectedBytes != nil {
			t.Fatal("a reported count contradicted the independent reader and was accepted")
		}

		cutBefore := f.response.CutStream(neverOpened)
		if _, err := f.observer.Reader(neverOpened); !errors.Is(err, exportflow.ErrClosed) {
			t.Fatal("pre-open cut had already made a receiver")
		}
		if err := neverOpened.Open(t.Context()); !errors.Is(err, exportflow.ErrRevoked) {
			t.Fatal("a stopped reservation reopened")
		}
		time.Sleep(time.Nanosecond)
		zero := int64(0)
		r = exportflow.Receipt{Binding: cutBefore.Report().Binding, ObservedAt: time.Now(),
			State: exportflow.NoStream, ProtectedBytes: &zero, ResumeRefused: true}
		if o := f.observer.CheckStream(cutBefore, neverOpened, r); o.Effect != "blocked_before_data" ||
			o.ProtectedBytes == nil || *o.ProtectedBytes != 0 {
			t.Fatal("verified lack of stream is distinct from unknown")
		}
		control := open(t, f.observer, sibling)
		transfer(t, sibling, control, "okay")
		if err := sibling.Close(); err != nil {
			t.Fatal(err)
		}
		requireEnd(t, control)
	})
}

func TestRelyingExportGenerationFenceAndIndependentReadback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { checkGenerationFence(t, time.Nanosecond) })
}

func TestRelyingExportGenerationTiedCutIsNotProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { checkGenerationFence(t, 0) })
}

func checkGenerationFence(t *testing.T, gap time.Duration) {
	t.Helper()
	f := setupRelyingExport(t, exportflow.ModeLoopbackTrial)
	stale := reserve(t, f.app, "settled old scope")
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	current, err := f.host.ReplaceAppGeneration(f.app)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.Prepare("past scope", time.Second); !errors.Is(err, exportflow.ErrDenied) {
		t.Fatal("the retired exporter could prepare a current grant")
	}
	if _, err := f.response.ApproveGenerationCut(stale); !errors.Is(err, exportflow.ErrDenied) {
		t.Fatal("a retired grant could approve a current cut")
	}
	a := reserve(t, current, "first more")
	reserved := reserve(t, current, "companion")
	neighbor := reserve(t, f.peer, "unaffected")
	foreign := setupRelyingExport(t, exportflow.ModeLoopbackTrial)
	if _, err := foreign.response.ApproveGenerationCut(a); !errors.Is(err, exportflow.ErrDenied) {
		t.Fatal("response from another installation acquired the local grant")
	}
	r := open(t, f.observer, a)
	before := transfer(t, a, r, "first")
	readTick := time.Now()
	// Virtual time only. A coarse host clock cannot order same-tick observations.
	time.Sleep(gap)
	approval, err := f.response.ApproveGenerationCut(a)
	if err != nil {
		t.Fatal(err)
	}
	cut := f.response.CutGeneration(approval)
	if elapsed := time.Since(readTick); elapsed != gap {
		t.Fatalf("virtual clock advanced by %v, want %v", elapsed, gap)
	}
	unverified := cut.Report()
	if unverified.Execution != "executed" || unverified.Effect != "unverified" ||
		unverified.ProtectedBytesBefore != nil || unverified.ProtectedBytesAfter != nil ||
		unverified.GrantID != a.GrantID() || unverified.InstanceID == (exportflow.ID{}) ||
		unverified.AlertID == (exportflow.ID{}) || unverified.ActionID == (exportflow.ID{}) {
		t.Fatal("underlying execution did not bind its exact local origin")
	}
	if again := f.response.CutGeneration(approval); again.Report().Binding != unverified.Binding {
		t.Fatal("exact approval retry minted a second action")
	}
	requireEnd(t, r)
	reserveRejected := reserved.Open(t.Context())
	originRejected := a.Open(t.Context())
	fresh, freshRejected := current.Prepare("new approved data", time.Second)
	if !errors.Is(reserveRejected, exportflow.ErrExportGenerationStopped) ||
		!errors.Is(originRejected, exportflow.ErrExportGenerationStopped) ||
		!errors.Is(freshRejected, exportflow.ErrExportGenerationStopped) || fresh.GrantID() != (exportflow.ID{}) {
		t.Fatal("reserved and fresh application admission survived the precise fence")
	}
	time.Sleep(time.Nanosecond) // Ensure a later readback even when delivery and cut share a tick.
	zero := int64(0)
	proof := exportflow.GenerationReadback{Binding: unverified.Binding, Origin: a, ObservedAt: time.Now(),
		FreshRefused: freshRejected != nil, ResumeRefused: originRejected != nil, NewProtectedBytes: &zero,
		Streams: []exportflow.GrantReadback{
			{Grant: a, Terminal: true, Before: &before, After: &zero},
			{Grant: reserved, Terminal: true, Before: &zero, After: &zero},
		},
	}
	if o := foreign.observer.CheckGeneration(cut, proof); o.Effect != "unverified" {
		t.Fatal("another installation's witness confirmed the control")
	}
	staleProof := proof
	staleProof.Origin = stale
	if o := f.observer.CheckGeneration(cut, staleProof); o.Effect != "unverified" {
		t.Fatal("a retired origin confirmed the current generation")
	}
	if gap == 0 {
		o := f.observer.CheckGeneration(cut, proof)
		if o.Effect != "unverified" || o.SignalToEvidenceUS != nil || o.ProtectedBytesAfter != nil {
			t.Fatal("same-tick observation falsely proved zero post-cut delivery")
		}
		return
	}
	if o := f.observer.CheckGeneration(cut, proof); o.Effect != "workload_contained" ||
		o.ProtectedBytesBefore == nil || *o.ProtectedBytesBefore != before ||
		o.ProtectedBytesAfter == nil || *o.ProtectedBytesAfter != 0 {
		t.Fatal("exact receiver observations did not prove a bounded contained generation")
	}
	claimedBefore := before + 1
	proof.Streams[0].Before = &claimedBefore
	if o := f.observer.CheckGeneration(cut, proof); o.Effect != "unverified" {
		t.Fatal("generation effect claimed bytes the receiver did not observe")
	}
	proof.Streams[0].Before = &before
	unboundNewBytes := int64(1)
	proof.NewProtectedBytes = &unboundNewBytes
	if o := f.observer.CheckGeneration(cut, proof); o.Effect != "unverified" {
		t.Fatal("an aggregate without an actual receiver became an observed effect")
	}
	proof.NewProtectedBytes = &zero
	proof.Streams[1].Grant = neighbor
	if o := f.observer.CheckGeneration(cut, proof); o.Effect != "unverified" {
		t.Fatal("same identity and resource on separate workload confirmed an unrelated effect")
	}
	other := open(t, f.observer, neighbor)
	transfer(t, neighbor, other, "unaffected")
	if err := neighbor.Close(); err != nil {
		t.Fatal(err)
	}
	requireEnd(t, other)
}

func TestRelyingExportStaleProducerAndDryRunRemainBounded(t *testing.T) {
	f := setupRelyingExport(t, exportflow.ModeDryRun)
	next, err := f.host.ReplaceAppGeneration(f.app)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.Prepare("past scope", time.Second); !errors.Is(err, exportflow.ErrDenied) {
		t.Fatal("stale installed application could issue a current export")
	}
	stream := reserve(t, next, "good")
	var missingContext context.Context // Deliberately absent: opening a stream without a context must fail.
	if err := stream.Open(missingContext); err == nil {
		t.Fatal("nil context was admitted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := stream.Open(canceled); err == nil {
		t.Fatal("canceled opener was admitted")
	}
	r := open(t, f.observer, stream)
	if o := f.response.CutStream(stream).Report(); o.Execution != "dry_run" || o.Effect != "not_requested" {
		t.Fatal("dry run acted or simulated an independent effect")
	}
	approval, err := f.response.ApproveGenerationCut(stream)
	if err != nil {
		t.Fatal(err)
	}
	if o := f.response.CutGeneration(approval).Report(); o.Execution != "dry_run" || o.Effect != "unverified" {
		t.Fatal("dry-run generation acted or claimed a receiver observation")
	}
	transfer(t, stream, r, "good")
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	requireEnd(t, r)
}

func TestRelyingExportOpenCutBeforeFirstByte(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setupRelyingExport(t, exportflow.ModeLoopbackTrial)
		g := reserve(t, f.app, "approved")
		reader := open(t, f.observer, g)
		cut := f.response.CutStream(g)
		out := cut.Report()
		if out.Execution != "executed" || out.Effect != "unverified" || out.ProtectedBytes != nil || out.SignalToEvidenceUS != nil {
			t.Fatal("a successful close was treated as proof")
		}

		// A claimed zero must not be accepted before the receiver sees EOF.
		claim := int64(0)
		proof := exportflow.Receipt{Binding: out.Binding, ObservedAt: time.Now(), State: exportflow.ReceiverEnded,
			ProtectedBytes: &claim, ResumeRefused: true}
		unproven := func(label string, observer exportflow.ExportObserver, r exportflow.Receipt) {
			t.Helper()
			got := observer.CheckStream(cut, g, r)
			if got.Effect != "unverified" || got.SignalToEvidenceUS != nil {
				t.Fatalf("%s confirmed a cut without independent evidence", label)
			}
			if r.ProtectedBytes == nil && got.ProtectedBytes != nil {
				t.Fatalf("%s promoted an unknown count", label)
			}
		}
		unproven("no terminal observation", f.observer, proof)
		var first [1]byte
		n, err := reader.Read(first[:])
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatal("the independent receiver did not observe an empty stream ending")
		}
		resume := g.Open(t.Context())
		if !errors.Is(resume, exportflow.ErrRevoked) {
			t.Fatal("the opened grant was reusable")
		}
		time.Sleep(time.Nanosecond) // Virtual clock: capture a readback strictly after the refusal.
		observed := int64(n)
		proof.ProtectedBytes = &observed
		proof.ResumeRefused = errors.Is(resume, exportflow.ErrRevoked)
		proof.ObservedAt = time.Now()
		bad := proof
		bad.ProtectedBytes = nil
		unproven("unknown count", f.observer, bad)
		bad = proof
		bad.ResumeRefused = false
		unproven("missing resume proof", f.observer, bad)
		bad = proof
		bad.State = exportflow.NoStream
		unproven("open stream mistaken for unopened", f.observer, bad)
		bad = proof
		bad.Binding.InstanceID = exportflow.ID{}
		unproven("wrong instance", f.observer, bad)
		unproven("other observer", setupRelyingExport(t, exportflow.ModeLoopbackTrial).observer, proof)

		got := f.observer.CheckStream(cut, g, proof)
		if got.Binding != out.Binding || got.Execution != "executed" || got.Effect != "blocked_before_data" ||
			got.ProtectedBytes == nil || *got.ProtectedBytes != 0 || got.SignalToEvidenceUS == nil || *got.SignalToEvidenceUS < 0 {
			t.Fatalf("expected blocked_before_data after empty EOF and refused resume; got %s", got.Effect)
		}
		t.Logf("opened cut: receiver_bytes=%d signal_to_evidence_us=%d", *got.ProtectedBytes, *got.SignalToEvidenceUS)
	})
}
