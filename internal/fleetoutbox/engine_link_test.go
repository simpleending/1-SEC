package fleetoutbox

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func fleetIsolatedEngine(t *testing.T) (*core.Engine, core.OperatorInfo) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.Cloud.Enabled, cfg.Cloud.RemoteCommandsEnabled, cfg.RustEngine.Enabled = false, false, false
	cfg.Audit.Enabled, cfg.AuditReceiver.Enabled, cfg.Sensors.Enabled = false, false, false
	cfg.Alerts.EnableConsole, cfg.Alerts.WebhookURLs, cfg.Enforcement = false, nil, nil
	cfg.Operators = core.OperatorConfig{Enabled: true, StateDir: t.TempDir()}
	cfg.Server.APIKeys = []string{"fixture-only-bootstrap"}
	engine, err := core.NewEngine(cfg) // purposefully not Start
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Shutdown() })
	_, key, err := engine.Operators.Enroll(core.OperatorSpec{ID: "fixture-writer", Role: "administrator", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, ok := engine.Operators.Authenticate(key)
	if !ok {
		t.Fatal("temporary authorized native writer not established")
	}
	return engine, actor
}

func benignPipelineAlert(at time.Time) *core.Alert {
	event := core.NewSecurityEvent("runtime_watcher", "file_integrity_violation", core.SeverityLow, "fixture-only field inventory")
	alert := core.NewAlert(event, "fixture-only alert title", "fixture-only local file note")
	alert.Timestamp, alert.ObservationOnly = at, true
	alert.Metadata["private_file"] = "fixture-only-value"
	return alert
}

// This independent test receiver persists exactly one fictional frame,
// fsyncs and reads it back before signing, and never substitutes an existing
// different frame. The readback path cannot create or write a frame. This is
// not the Web datastore or a crash recovery claim.
func fixtureReceiverReceipt(path string, pinned consent, signer ed25519.PrivateKey, frame batch, persist bool) (receipt, bool) {
	if frame.first != 1 || frame.last != 1 || len(frame.body) > batchBytes || digestHex([]byte(frame.body)) != frame.digest {
		return receipt{}, false
	}
	pub := signer.Public().(ed25519.PublicKey)
	key, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return receipt{}, false
	}
	want := receipt{KeyID: digestHex(key), Binding: scopeBinding(pinned.scope), Epoch: pinned.scope.epoch,
		First: frame.first, Last: frame.last, Digest: frame.digest, Watermark: frame.last}
	record, err := json.Marshal([2]string{string(receiptBytes(want)), frame.body})
	if err != nil {
		return receipt{}, false
	}
	if persist {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return receipt{}, false
		}
		n, writeErr := f.Write(record)
		syncErr := f.Sync()
		closeErr := f.Close()
		if n != len(record) || writeErr != nil || syncErr != nil || closeErr != nil {
			return receipt{}, false
		}
	}
	verify, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return receipt{}, false
	}
	got, readErr := io.ReadAll(io.LimitReader(verify, int64(len(record)+1)))
	syncErr, closeErr := verify.Sync(), verify.Close()
	if readErr != nil || syncErr != nil || closeErr != nil || string(got) != string(record) {
		return receipt{}, false
	}
	want.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, receiptBytes(want)))
	return want, true
}

func TestFleetEngineSourceCommitsAndRecoversExactSignedReceiverReceipt(t *testing.T) {
	engine, actor := fleetIsolatedEngine(t)
	lab := fixture(t)
	local, account := make(chan struct{}), make(chan struct{})
	key := lab.signer.Public().(ed25519.PublicKey)
	noConsent := lab.grant
	noConsent.account = false
	if attachEngineFleet(engine, actor, noConsent, local, account, [32]byte{79}, key, func() time.Time { return lab.now }) != nil {
		t.Fatal("a named local administrator alone enabled Fleet")
	}
	engine.Pipeline.Process(benignPipelineAlert(lab.now.Add(-2 * time.Minute)))

	link := attachEngineFleet(engine, actor, lab.grant, local, account, [32]byte{79}, key, func() time.Time { return lab.now })
	if link == nil || len(link.intake) != 0 {
		t.Fatal("explicit installer failed or replayed previously recorded alerts")
	}
	engine.Pipeline.Process(benignPipelineAlert(lab.now.Add(-2 * time.Minute)))
	allowed := benignPipelineAlert(lab.now)
	engine.Pipeline.Process(allowed)
	unsupported := benignPipelineAlert(lab.now)
	unsupported.Type = "fixture_type_not_in_roster"
	engine.Pipeline.Process(unsupported)
	if engine.Pipeline.Count() != 4 || len(link.intake) != 1 {
		t.Fatal("optional writer interfered with the engine's actual alert pipeline or admitted old/unsupported alerts")
	}

	receiverPath := filepath.Join(t.TempDir(), "synthetic-committed-frame.json")
	var first batch
	ok := link.drain(context.Background(), func(b batch) (receipt, bool) {
		first = b
		if strings.Contains(b.body, "fixture-only") || strings.Contains(b.body, allowed.ID) ||
			!strings.Contains(b.body, "\"observation_only\":true") || strings.Contains(b.body, "\"effect\"") {
			t.Fatal("unsupported raw data or action effect crossed the local Fleet handoff")
		}
		if _, found := fixtureReceiverReceipt(receiverPath, lab.grant, lab.signer, b, false); found {
			t.Fatal("receipt lookup created a record before any receiver commit")
		}
		if r, stored := fixtureReceiverReceipt(receiverPath, lab.grant, lab.signer, b, true); !stored || !validSignature(key, r) {
			t.Fatal("separate disposable receiver did not persist/sign exact bytes")
		}
		return receipt{}, false // authorized commit, deliberately lost receipt
	})
	j := link.spool.store.(*engineFleetJournal)
	if ok || j.state.acked != 0 || first.first != 1 || first.last != 1 ||
		j.state.pending.digest != first.digest || !j.state.pending.submissionAdmitted {
		t.Fatal("missing receipt committed sender progress or lost the admitted frame")
	}
	if link.drain(context.Background(), func(batch) (receipt, bool) {
		t.Fatal("an ordinary drain tried to resend an already admitted frame")
		return receipt{}, false
	}) || j.state.acked != 0 || j.state.pending.digest != first.digest {
		t.Fatal("ordinary drain changed the unsettled range")
	}
	recovered, found := fixtureReceiverReceipt(receiverPath, lab.grant, lab.signer, first, false)
	if !found || !link.ackReceipt(context.Background(), recovered) ||
		j.state.acked != 1 || j.state.pending != (pendingBatch{}) || len(j.state.rows) != 0 {
		t.Fatal("exact previously committed receipt did not advance and clear the sender prefix")
	}
	close(account)
	engine.Pipeline.Process(benignPipelineAlert(lab.now))
	if engine.Pipeline.Count() != 5 || len(link.intake) != 0 ||
		link.drain(context.Background(), func(batch) (receipt, bool) {
			t.Fatal("revoked account epoch reached the private sender")
			return receipt{}, false
		}) {
		t.Fatal("revocation either affected local detection or still admitted Fleet data")
	}
}

func TestFleetEngineShadowCoverageOnSaturationAndRetiredWriter(t *testing.T) {
	engine, actor := fleetIsolatedEngine(t)
	lab := fixture(t)
	local, account := make(chan struct{}), make(chan struct{})
	key := lab.signer.Public().(ed25519.PublicKey)
	link := attachEngineFleet(engine, actor, lab.grant, local, account, [32]byte{79}, key, func() time.Time { return lab.now })
	if link == nil {
		t.Fatal("fixture writer not installed")
	}
	for i := 0; i <= spoolLimit; i++ {
		engine.Pipeline.Process(benignPipelineAlert(lab.now))
	}
	j := link.spool.store.(*engineFleetJournal)
	if !link.unknown.Load() || len(link.intake) != spoolLimit || j.state.assigned != 0 ||
		engine.Pipeline.Count() != spoolLimit+1 {
		t.Fatal("source staging loss became a phantom sequence or blocked local alerts")
	}
	_, _, err := engine.Operators.Rotate(actor.ID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal("fixture local writer credential could not retire")
	}
	if link.drain(context.Background(), func(batch) (receipt, bool) {
		t.Fatal("a replaced real native operator credential handed off bytes")
		return receipt{}, false
	}) || j.state.assigned != 0 {
		t.Fatal("stale writer moved the granted epoch")
	}
}

func TestFleetEngineCommitBeforeRevocationDoesNotAuthorizeLateAck(t *testing.T) {
	engine, actor := fleetIsolatedEngine(t)
	lab := fixture(t)
	local, account := make(chan struct{}), make(chan struct{})
	key := lab.signer.Public().(ed25519.PublicKey)
	link := attachEngineFleet(engine, actor, lab.grant, local, account, [32]byte{71}, key, func() time.Time { return lab.now })
	if link == nil {
		t.Fatal("isolated current writer unavailable")
	}
	engine.Pipeline.Process(benignPipelineAlert(lab.now))
	path := filepath.Join(t.TempDir(), "synthetic-isolated-late-ack.json")
	var proof receipt
	if link.drain(context.Background(), func(b batch) (receipt, bool) {
		r, ok := fixtureReceiverReceipt(path, lab.grant, lab.signer, b, true)
		if !ok {
			t.Fatal("receiver did not commit the previously authorized bytes")
		}
		proof = r
		close(account)
		return r, true
	}) {
		t.Fatal("account loss after receiver commit left old sender authority live")
	}
	j := link.spool.store.(*engineFleetJournal)
	if j.state.acked != 0 || j.state.pending.digest != proof.Digest || !validSignature(key, proof) ||
		link.spool.accept(proof) {
		t.Fatal("a revoked writer advanced on a real historical checkpoint or lost its pending binding")
	}
}
