package dashboardauthority

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type fixtureBroker struct {
	mu     sync.Mutex
	done   chan struct{}
	claims [3]AccountClaim
}

func (b *fixtureBroker) Done() <-chan struct{} { return b.done }

func (b *fixtureBroker) WithCurrent(_ context.Context, request AccountClaim, mark func(AccountClaim) bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return mark(b.claims[request.Permission-1])
}

func parentFixture(t *testing.T) (*core.Engine, Plan, *fixtureBroker) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.Enforcement, cfg.RustEngine.Enabled, cfg.Cloud.Enabled, cfg.Cloud.RemoteCommandsEnabled = nil, false, false, false
	cfg.Audit.Enabled, cfg.AuditReceiver.Enabled, cfg.Sensors.Enabled = false, false, false
	cfg.Operators = core.OperatorConfig{Enabled: true, StateDir: t.TempDir()}
	cfg.Server.APIKeys = []string{"fixture-bootstrap-never-network"}
	e, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e.Context().Err() == nil {
			_ = e.Shutdown()
		}
	})
	enroll := func(id, role string) core.OperatorInfo {
		_, token, err := e.Operators.Enroll(core.OperatorSpec{ID: id, Role: role, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		info, ok := e.Operators.Authenticate(token)
		if !ok {
			t.Fatal("fixture native account did not authenticate")
		}
		return info
	}
	now := time.Now().UTC()
	p := Plan{
		Scope: Scope{strings.Repeat("a", 64), strings.Repeat("b", 64), [16]byte{4}},
		Epoch: 2, LocalApproved: true, LocalLoss: make(chan struct{}), ExpiresAt: now.Add(4 * time.Minute),
		Writer: enroll("fixture-engine-writer", "administrator"),
		Viewer: enroll("fixture-local-viewer", "viewer"), Now: func() time.Time { return now },
	}
	for i := range p.Claims {
		p.Claims[i] = AccountClaim{Scope: p.Scope, Subject: [16]byte{1}, Session: [16]byte{2}, Revision: [16]byte{3},
			NamedOperator: p.Viewer.ID, Permission: Permission(i + 1), ExpiresAt: now.Add(5 * time.Minute)}
	}
	p.Claims[0].NamedOperator, p.Claims[0].Session = p.Writer.ID, [16]byte{5}
	return e, p, &fixtureBroker{done: make(chan struct{}), claims: p.Claims}
}

func TestDashboardParentNamedLeasesAndInCustodySigning(t *testing.T) {
	e, plan, broker := parentFixture(t)
	ctx := context.Background()
	rejected := plan
	rejected.LocalApproved = false
	if p, err := New(ctx, e, rejected, broker); err == nil || p != nil {
		t.Fatal("account authority alone enrolled a writer")
	}
	parent, err := New(ctx, e, plan, broker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.Retire)
	write, fleet, status := parent.Lease(FleetWrite), parent.Lease(FleetRead), parent.Lease(ProviderStatusRead)
	copyEngine := &core.Engine{Config: e.Config, Bus: e.Bus, Pipeline: e.Pipeline, Registry: e.Registry}
	if !write.EngineMatches(e) || write.EngineMatches(copyEngine) {
		t.Fatal("parent must pin the installed engine object")
	}
	if write.Binding().ID == fleet.Binding().ID || fleet.Binding().ID == status.Binding().ID ||
		write.Binding().ID == status.Binding().ID {
		t.Fatal("three independent permissions share a single grant")
	}
	if _, _, ok := fleet.PublicWriter(ctx); ok || status.WithNative(ctx, FleetRead, func(Binding) bool { return true }) ||
		write.WithNative(ctx, ProviderStatusRead, func(Binding) bool { return true }) ||
		!fleet.WithNative(ctx, FleetRead, func(b Binding) bool { return b.Scope == plan.Scope }) {
		t.Fatal("read and write authority crossed roles")
	}
	der, id, ok := write.PublicWriter(ctx)
	pub, err := x509.ParsePKIXPublicKey(der)
	if !ok || err != nil || id != digest(der) {
		t.Fatal("only the installed public verifier should be handed off")
	}
	canonical := func(path, binding string, epoch uint64, age int64) []byte {
		raw, _ := json.Marshal([]any{"1sec-local-fleet-request-v1", "POST", path, id, binding, epoch, plan.Now().Unix() + age, strings.Repeat("c", 64)})
		return raw
	}
	b := write.Binding()
	p := canonical("/local/v1/fleet/batches", b.FleetBinding(), b.Epoch, 0)
	if sig, ok := write.SignFleet(ctx, p); !ok || !ed25519.Verify(pub.(ed25519.PublicKey), p, sig) {
		t.Fatal("exact confined writer signing did not verify")
	}
	for _, raw := range [][]byte{
		canonical("/not-a-fleet-path", b.FleetBinding(), b.Epoch, 0),
		canonical("/local/v1/fleet/batches", strings.Repeat("0", 64), b.Epoch, 0),
		canonical("/local/v1/fleet/batches", b.FleetBinding(), b.Epoch+1, 0),
		canonical("/local/v1/fleet/batches", b.FleetBinding(), b.Epoch, 31),
		append(append([]byte(nil), p...), ' '),
	} {
		if sig, ok := write.SignFleet(ctx, raw); ok || sig != nil {
			t.Fatal("noncanonical or stale scope could ask the protected key to sign")
		}
	}
	broker.claims[2].Session = [16]byte{99}
	if status.WithNative(ctx, ProviderStatusRead, func(Binding) bool { return true }) ||
		!fleet.WithNative(ctx, FleetRead, func(Binding) bool { return true }) {
		t.Fatal("old session authority leaked to another reader or damaged separate authority")
	}
	attached := 0
	if !write.AttachWriter(ctx, func() { attached++ }) || write.AttachWriter(ctx, func() { attached++ }) || attached != 1 {
		t.Fatal("more than one engine writer attached")
	}
	alias := *parent
	alias.Retire()
	if sig, ok := write.SignFleet(ctx, p); ok || sig != nil || live(status.Done()) || live(fleet.Done()) {
		t.Fatal("retired parent copies remained usable")
	}
}

func TestDashboardParentCommitRevokeLinearization(t *testing.T) {
	e, plan, broker := parentFixture(t)
	p, err := New(context.Background(), e, plan, broker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Retire)
	b := p.Lease(FleetWrite).Binding()
	request := CommitBinding{Scope: b.FleetBinding(), Epoch: b.Epoch, First: 1, Last: 2, Digest: strings.Repeat("a", 64)}
	ctx := t.Context()
	entered, release, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	defer finish()
	result := make(chan error, 1)
	go func() {
		proof, err := p.Receiver().Commit(ctx, request, func(v CommitBinding) (CommitProof, error) {
			close(entered)
			<-release // ordered in-process fixture, not a network callback
			return CommitProof{v, v.Last}, nil
		})
		if err == nil && proof.Target != request {
			err = errors.New("mismatched transaction result")
		}
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("receiver transaction was not entered")
	}
	go func() { p.Retire(); close(stopped) }()
	select {
	case <-p.Lease(FleetRead).Done():
	case <-time.After(time.Second):
		t.Fatal("local view-loss signal did not close while earlier transaction drained")
	}
	select {
	case <-stopped:
		t.Fatal("retirement overtook an already admitted commit")
	default:
	}
	finish()
	if err := <-result; err != nil {
		t.Fatal("earlier commit did not settle before retirement")
	}
	<-stopped
	if _, err := p.Receiver().Commit(ctx, request, func(CommitBinding) (CommitProof, error) {
		t.Fatal("a later receiver transaction entered after ordered retire")
		return CommitProof{}, nil
	}); !errors.Is(err, ErrDenied) {
		t.Fatal("old generation was not denied after revoke")
	}
}

type pausingFixtureBroker struct {
	*fixtureBroker
	hold         atomic.Bool
	wait, resume chan struct{}
}

func (b *pausingFixtureBroker) WithCurrent(ctx context.Context, claim AccountClaim, mark func(AccountClaim) bool) bool {
	return b.fixtureBroker.WithCurrent(ctx, claim, func(current AccountClaim) bool {
		if b.hold.Swap(false) {
			close(b.wait)
			<-b.resume // deliberately held before the actual current-account marker
		}
		return mark(current)
	})
}

func awaitParentFixture(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("fixture ordering gate did not settle")
	}
}

func TestDashboardParentPostBrokerCutoff(t *testing.T) {
	for _, tt := range []struct{ loss, operation string }{
		{"retire", "receiver"},
		{"local", "attach"},
		{"account", "sign"},
		{"engine", "sign"},
		{"expiry", "receiver"},
		{"before-enable", "attach"},
		{"cancel", "receiver"},
	} {
		t.Run(tt.loss, func(t *testing.T) {
			e, plan, broker := parentFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var clock atomic.Int64
			start := plan.Now()
			clock.Store(start.UnixNano())
			plan.Now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
			local := make(chan struct{})
			plan.LocalLoss = local
			wait, resume := make(chan struct{}), make(chan struct{})
			paused := &pausingFixtureBroker{fixtureBroker: broker, wait: wait, resume: resume}
			parent, err := New(ctx, e, plan, paused)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(parent.Retire)
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(resume) }) }
			defer unblock()
			write := parent.Lease(FleetWrite)
			b := write.Binding()
			_, id, ok := write.PublicWriter(ctx)
			if !ok {
				t.Fatal("native writer not current before the pause")
			}
			req := CommitBinding{Scope: b.FleetBinding(), Epoch: b.Epoch, First: 1, Last: 1, Digest: strings.Repeat("d", 64)}
			raw, _ := json.Marshal([]any{"1sec-local-fleet-request-v1", "POST", "/local/v1/fleet/batches", id, req.Scope, b.Epoch, start.Unix(), req.Digest})
			paused.hold.Store(true)
			out := make(chan bool, 1)
			var invoked atomic.Int32
			go func() {
				switch tt.operation {
				case "receiver":
					proof, err := parent.Receiver().Commit(ctx, req, func(v CommitBinding) (CommitProof, error) {
						invoked.Add(1)
						return CommitProof{v, v.Last}, nil
					})
					out <- errors.Is(err, ErrDenied) && proof == (CommitProof{})
				case "attach":
					out <- !write.AttachWriter(ctx, func() { invoked.Add(1) })
				case "sign":
					sig, ok := write.SignFleet(ctx, raw)
					out <- !ok && sig == nil
				}
			}()
			awaitParentFixture(t, wait)
			settled := make(chan struct{})
			switch tt.loss {
			case "retire":
				go func() { parent.Retire(); close(settled) }()
				awaitParentFixture(t, write.Done())
			case "local":
				close(local)
				close(settled)
			case "account":
				close(broker.done)
				close(settled)
			case "engine":
				go func() { _ = e.Shutdown(); close(settled) }()
				awaitParentFixture(t, e.Context().Done())
			case "expiry":
				clock.Store(plan.ExpiresAt.UnixNano())
				close(settled)
			case "before-enable":
				clock.Store(start.Add(-time.Nanosecond).UnixNano())
				close(settled)
			case "cancel":
				cancel()
				close(settled)
			}
			unblock()
			select {
			case denied := <-out:
				if !denied || invoked.Load() != 0 {
					t.Fatal("operation crossed the cutoff before broker admission")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("broker-denied operation did not return")
			}
			awaitParentFixture(t, settled)
		})
	}
}

func TestDashboardParentReadDatasetUsesOnlyItsOwnCurrentReadLease(t *testing.T) {
	e, plan, broker := parentFixture(t)
	ctx := t.Context()
	parent, err := New(ctx, e, plan, broker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.Retire)
	write, fleet, status := parent.Lease(FleetWrite), parent.Lease(FleetRead), parent.Lease(ProviderStatusRead)
	w := write.Binding()
	want := DatasetLocator{Tenant: plan.Scope.Tenant, Instance: plan.Scope.Instance, WriterGrant: w.GrantHex(), Epoch: w.Epoch}
	var reads int
	for _, rc := range []struct {
		lease   Lease
		purpose Permission
	}{{fleet, FleetRead}, {status, ProviderStatusRead}} {
		if !rc.lease.WithReadDataset(ctx, rc.purpose, func(resolved ReadDataset) bool {
			reads++
			return resolved.Dataset == want && resolved.NamedOperator == plan.Viewer.ID && resolved.Permission == rc.purpose &&
				resolved.Dataset.WriterGrant != rc.lease.Binding().GrantHex()
		}) {
			t.Fatal("current read lease did not resolve the confined writer dataset")
		}
	}
	blocked := func(ReadDataset) bool { reads++; return true }
	if fleet.WithReadDataset(ctx, ProviderStatusRead, blocked) || status.WithReadDataset(ctx, FleetRead, blocked) ||
		write.WithReadDataset(ctx, FleetRead, blocked) || write.WithReadDataset(ctx, FleetWrite, blocked) ||
		(Lease{}).WithReadDataset(ctx, FleetRead, blocked) || fleet.WithReadDataset(ctx, FleetRead, nil) || reads != 2 {
		t.Fatal("a different purpose or writer borrowed read authority")
	}
	broker.mu.Lock()
	broker.claims[1].Session = [16]byte{0x42}
	broker.mu.Unlock()
	if fleet.WithReadDataset(ctx, FleetRead, blocked) || reads != 2 ||
		!status.WithReadDataset(ctx, ProviderStatusRead, func(resolved ReadDataset) bool { return resolved.Dataset == want }) {
		t.Fatal("a stale account denial either resolved data or canceled unrelated read authority")
	}
	if _, _, ok := status.PublicWriter(ctx); ok {
		t.Fatal("locator authorized a writer")
	}
	parent.Retire()
	if status.WithReadDataset(ctx, ProviderStatusRead, blocked) || reads != 2 {
		t.Fatal("retired status locator was disclosed")
	}
}

func TestDashboardParentCannotOutliveCurrentNativeCredential(t *testing.T) {
	e, plan, broker := parentFixture(t)
	ctx := t.Context()
	// Keep the registry wall clock untouched; choose a plan whose eligible
	// four-second window would extend beyond the installed credential.
	start := plan.Writer.ExpiresAt.Add(-2 * time.Second)
	plan.Now = func() time.Time { return start }
	plan.ExpiresAt = start.Add(4 * time.Second)
	for i := range plan.Claims {
		plan.Claims[i].ExpiresAt = plan.ExpiresAt
	}
	broker.claims = plan.Claims
	if p, err := New(ctx, e, plan, broker); p != nil || !errors.Is(err, ErrDenied) {
		t.Fatal("pair could outlive the verified native operator")
	}
}
