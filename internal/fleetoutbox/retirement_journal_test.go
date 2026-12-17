package fleetoutbox

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// Storage fixtures deliberately bypass parent provenance to test the real
// filesystem substrate by itself. This helper is never in a product build.
func (j retirementJournal) verifyFixture(ctx context.Context, p *pendingRetirement, raw []byte, current retirementJournalAuthority) (confirmedRetirement, bool) {
	return j.verifyAtLocalMark(ctx, p, raw, current, func(mark func() bool) bool { return mark() })
}

func fixtureOwnedRetirement(intent retirementJournalIntent) retirementJournalAuthority {
	return func(_ context.Context, want retirementJournalIntent, mark func(retirementJournalIntent) bool) bool {
		return want == intent && mark(intent)
	}
}

func TestFleetRetirementJournalReopenRetainsOriginalExactReceipt(t *testing.T) {
	f := newRetirementFixture()
	watermark := uint64(21)
	first := f.pending(&watermark)
	intent := retirementIntentFor(first)
	name := f.request + ".fleet-retirement"
	dir := newRetirementJournalFixture(t, name, retirementPendingBytes(intent))
	open := func() *os.Root {
		t.Helper()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal("open protected fixture root")
		}
		return root
	}
	ctx := context.Background()
	authority := fixtureOwnedRetirement(intent)
	root := open()
	defer func() { _ = root.Close() }()
	initial := retirementJournal{root: root}
	wire := signRetirementFixture(t, f.reply(t, watermark), f.fixture, "1sec-local-revoke-v1")
	if got := initial.read(ctx, intent, authority); got.phase != retirementJournalPending {
		t.Fatal("exact protected record not pending")
	}
	if _, ok := initial.verifyFixture(ctx, first, wire, authority); !ok {
		t.Fatal("durable native confirmation did not commit")
	}
	if err := root.Close(); err != nil {
		t.Fatal("close fixture before reopen")
	}

	root = open()
	restarted := retirementJournal{root: root}
	if got := restarted.read(ctx, intent, authority); got != (retirementStoredProof{phase: retirementJournalConfirmed, ackDigest: sha256.Sum256(wire)}) {
		t.Fatal("original terminal receipt digest did not survive reopen")
	}
	fresh := f.pending(&watermark)
	if first.state == fresh.state {
		t.Fatal("fixture reused process-local memory")
	}
	if _, ok := restarted.verifyFixture(ctx, fresh, wire, authority); ok {
		t.Fatal("a recovered terminal receipt was confirmed again")
	}
	if got := restarted.read(ctx, intent, nil); got.phase != retirementJournalUnknown {
		t.Fatal("protected historical proof visible without local authority")
	}
}

func TestFleetRetirementJournalUnknownAndCorruptNeverRearmed(t *testing.T) {
	for _, name := range []string{"missing", "partial-commit", "wrong-digest", "legacy-frame"} {
		t.Run(name, func(t *testing.T) {
			f := newRetirementFixture()
			watermark := uint64(0)
			p := f.pending(&watermark)
			intent := retirementIntentFor(p)
			file := f.request + ".fleet-retirement"
			data := retirementPendingBytes(intent)
			switch name {
			case "missing":
				data = nil
			case "partial-commit":
				data = append(data, 1, 2)
			case "wrong-digest":
				data[len(data)-1] ^= 1
			case "legacy-frame":
				copy(data, []byte("1SEC-FLEET-RETIRE-V1\n"))
			}
			dir := newRetirementJournalFixture(t, file, data)
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal("open local fixture root")
			}
			defer root.Close()
			j := retirementJournal{root: root}
			ctx := context.Background()
			authority := fixtureOwnedRetirement(intent)
			wire := signRetirementFixture(t, f.reply(t, watermark), f.fixture, "1sec-local-revoke-v1")
			if got := j.read(ctx, intent, authority); got.phase != retirementJournalUnknown {
				t.Fatal("ambiguous local record gave a status")
			}
			if _, ok := j.verifyFixture(ctx, p, wire, authority); ok {
				t.Fatal("unknown local record was rearmed")
			}
			raw, err := os.ReadFile(filepath.Join(dir, file))
			if data == nil {
				if !os.IsNotExist(err) {
					t.Fatal("missing record was recreated")
				}
			} else if err != nil || string(raw) != string(data) {
				t.Fatal("corrupt local record changed")
			}
		})
	}
}

func TestFleetRetirementJournalCurrentTrustAndOriginalWindow(t *testing.T) {
	f := newRetirementFixture()
	watermark := uint64(13)
	p := f.pending(&watermark)
	intent := retirementIntentFor(p)
	dir := newRetirementJournalFixture(t, f.request+".fleet-retirement", retirementPendingBytes(intent))
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal("open protected fixture")
	}
	defer root.Close()
	j := retirementJournal{root: root}
	ctx := context.Background()
	wire := signRetirementFixture(t, f.reply(t, watermark), f.fixture, "1sec-local-revoke-v1")
	for _, mode := range []string{"receiver-generation", "watermark", "epoch", "original-deadline"} {
		t.Run(mode, func(t *testing.T) {
			changed := intent
			switch mode {
			case "receiver-generation":
				changed.target.receiverTrustGeneration[0]++
			case "watermark":
				changed.target.watermark++
			case "epoch":
				changed.target.epoch++
			case "original-deadline":
				changed.deadlineUTC += "0"
			}
			wrong := func(_ context.Context, _ retirementJournalIntent, mark func(retirementJournalIntent) bool) bool {
				return mark(changed)
			}
			if _, ok := j.verifyFixture(ctx, p, wire, wrong); ok {
				t.Fatal("incorrect persisted pending authority was consumed")
			}
		})
	}
	if j.read(ctx, intent, fixtureOwnedRetirement(intent)).phase != retirementJournalPending {
		t.Fatal("invalid scope altered the pending state")
	}
	duplicateAuthority := func(_ context.Context, _ retirementJournalIntent, mark func(retirementJournalIntent) bool) bool {
		first, again := mark(intent), mark(intent)
		if !first || again {
			t.Error("expected at most one durable append inside the violated callback contract")
		}
		return first
	}
	if _, ok := j.verifyFixture(ctx, p, wire, duplicateAuthority); ok {
		t.Fatal("invalid outer callback claimed new confirmation")
	}
	if j.read(ctx, intent, fixtureOwnedRetirement(intent)).phase != retirementJournalConfirmed {
		t.Fatal("authorized historical reconciliation did not recover the terminal append")
	}
}

func TestFleetRetirementJournalConcurrentHandlesOneCommit(t *testing.T) {
	f := newRetirementFixture()
	watermark := uint64(4)
	p, q := f.pending(&watermark), f.pending(&watermark)
	intent := retirementIntentFor(p)
	dir := newRetirementJournalFixture(t, f.request+".fleet-retirement", retirementPendingBytes(intent))
	a, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal("first protected handle")
	}
	defer a.Close()
	b, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal("second protected handle")
	}
	defer b.Close()
	wire := signRetirementFixture(t, f.reply(t, watermark), f.fixture, "1sec-local-revoke-v1")
	authority := fixtureOwnedRetirement(intent)
	var group sync.WaitGroup
	var confirmed atomic.Int32
	start := make(chan struct{})
	for _, v := range []struct {
		root    *os.Root
		pending *pendingRetirement
	}{{a, p}, {b, q}} {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			if _, ok := (retirementJournal{root: v.root}).verifyFixture(context.Background(), v.pending, wire, authority); ok {
				confirmed.Add(1)
			}
		}()
	}
	close(start)
	group.Wait()
	if confirmed.Load() != 1 {
		t.Fatal("exact preprovisioned request should commit once across handles")
	}
}
