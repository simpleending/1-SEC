package fleetoutbox

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

type fleetParentBroker struct {
	done   chan struct{}
	claims [3]dashboardauthority.AccountClaim
}

func (b fleetParentBroker) Done() <-chan struct{} { return b.done }
func (b fleetParentBroker) WithCurrent(_ context.Context, request dashboardauthority.AccountClaim,
	mark func(dashboardauthority.AccountClaim) bool) bool {
	return mark(b.claims[request.Permission-1])
}

func TestProtectedFleetParentBenignEventAndExactLocalCommit(t *testing.T) {
	engine, writer := fleetIsolatedEngine(t)
	viewer, _, err := engine.Operators.Enroll(core.OperatorSpec{ID: "fixture-viewer", Role: "viewer", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope := dashboardauthority.Scope{Tenant: strings.Repeat("a", 64), Instance: strings.Repeat("b", 64), Incarnation: [16]byte{3}}
	p := dashboardauthority.Plan{Scope: scope, Epoch: 2, LocalApproved: true, LocalLoss: make(chan struct{}),
		Writer: writer, Viewer: viewer, ExpiresAt: now.Add(time.Minute), Now: func() time.Time { return now }}
	for i := range p.Claims {
		p.Claims[i] = dashboardauthority.AccountClaim{Scope: scope, Subject: [16]byte{8}, Session: [16]byte{9}, Revision: [16]byte{7},
			Permission: dashboardauthority.Permission(i + 1), NamedOperator: viewer.ID, ExpiresAt: now.Add(2 * time.Minute)}
	}
	p.Claims[0].NamedOperator, p.Claims[0].Session = writer.ID, [16]byte{10}
	ctx := t.Context()
	parent, err := dashboardauthority.New(ctx, engine, p, fleetParentBroker{make(chan struct{}), p.Claims})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.Retire)
	root, _, pin := fleetTLSFixture(t, now, net.IPv4(127, 0, 0, 1), 12, now.Add(-time.Minute), now.Add(time.Hour))
	receiverSeed := [32]byte{19}
	receiverKey := ed25519.NewKeyFromSeed(receiverSeed[:])
	pins := protectedFleetReceiver{rootDER: root, leafPin: pin, receiptKey: receiverKey.Public().(ed25519.PublicKey), expiresAt: now.Add(time.Hour)}
	write := parent.Lease(dashboardauthority.FleetWrite)
	fleetRead := parent.Lease(dashboardauthority.FleetRead)
	if newProtectedFleetClient(ctx, engine, writer, fleetRead, [32]byte{18}, pins) != nil {
		t.Fatal("a Fleet reader installed the writer")
	}
	engine.Pipeline.Process(benignPipelineAlert(now)) // pre-enrollment history must not replay
	expired := pins
	expired.expiresAt = now
	if newProtectedFleetClient(ctx, engine, writer, write, [32]byte{18}, expired) != nil {
		t.Fatal("expired paired trust manifest installed an active writer")
	}
	bad := pins
	bad.rootDER = []byte("fictional-invalid-root")
	if newProtectedFleetClient(ctx, engine, writer, write, [32]byte{18}, bad) != nil {
		t.Fatal("unverified root installed the producer")
	}
	client := newProtectedFleetClient(ctx, engine, writer, write, [32]byte{18}, pins)
	if client == nil || len(client.link.intake) != 0 ||
		newProtectedFleetClient(ctx, engine, writer, write, [32]byte{18}, pins) != nil {
		t.Fatal("writer missing, prior event replayed, or a second writer attached")
	}
	engine.Pipeline.Process(benignPipelineAlert(now)) // harmless observation on the real pipeline
	var received int
	var accepted dashboardauthority.CommitBinding
	publicDER, writerID, ok := write.PublicWriter(ctx)
	key, err := parseFixtureWriter(publicDER)
	if !ok || err != nil {
		t.Fatal("fixture directory couldn't pin the public writer")
	}
	client.http.Transport = localFleetFakeHTTP(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil || !strings.Contains(string(body), "\"severity\":\"LOW\"") ||
			!strings.Contains(string(body), "\"observation_only\":true") || strings.Contains(string(body), "fixture-only") {
			t.Fatal("failed exact minimization of the native observation")
		}
		signature, err := base64.RawURLEncoding.DecodeString(req.Header.Get("X-1SEC-Signature"))
		s := client.link.spool
		if err != nil || req.Header.Get("X-1SEC-Writer") != writerID ||
			!ed25519.Verify(key, localFleetPreimage(req.URL.Path, writerID, s.binding, s.grant.scope.epoch, now.Unix(), digestHex(body)), signature) {
			t.Fatal("paired fixture receiver did not authenticate the exact protected signature")
		}
		b := dashboardauthority.CommitBinding{Scope: s.binding, Epoch: s.grant.scope.epoch, First: 1, Last: 1, Digest: digestHex(body)}
		proof, err := parent.Receiver().Commit(ctx, b, func(bound dashboardauthority.CommitBinding) (dashboardauthority.CommitProof, error) {
			received++
			accepted = bound // bounded synthetic store; no durable or remote claim
			return dashboardauthority.CommitProof{Target: bound, Watermark: bound.Last}, nil
		})
		if err != nil || proof.Target != b {
			t.Fatal("protected receiver did not get one current transaction opportunity")
		}
		r := receipt{KeyID: s.keyID, Binding: b.Scope, Epoch: b.Epoch, First: b.First, Last: b.Last, Digest: b.Digest, Watermark: proof.Watermark}
		r.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(receiverKey, receiptBytes(r)))
		return localFleetReply(r), nil
	})
	if result := client.sendOne(ctx); result != localFleetReceiptOK || received != 1 || accepted.Last != 1 ||
		engine.Pipeline.Count() != 2 || client.link.spool.store.(*engineFleetJournal).state.acked != 1 {
		t.Fatal("isolated engine receipt did not settle one and only one harmless observation")
	}
	parent.Retire()
	engine.Pipeline.Process(benignPipelineAlert(now))
	if result := client.sendOne(ctx); result != localFleetWriterLost || received != 1 || engine.Pipeline.Count() != 3 {
		t.Fatal("retired authority transmitted or disabled the deterministic local pipeline")
	}
}

func parseFixtureWriter(der []byte) (ed25519.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	k, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errLocalFleetTrust
	}
	return k, nil
}
