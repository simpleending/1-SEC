package fleetoutbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

type retirementFixture struct {
	start, now time.Time
	request    string
	pin        dashboardauthority.WriterAuthorityPin
	public     ed25519.PublicKey
	fixture    ed25519.PrivateKey
}

func newRetirementFixture() *retirementFixture {
	at := time.Date(2026, time.December, 16, 0, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)) // Synthetic fixture only.
	return &retirementFixture{start: at, now: at, request: strings.Repeat("a", 64), fixture: key,
		public: key.Public().(ed25519.PublicKey), pin: dashboardauthority.WriterAuthorityPin{
			Binding: strings.Repeat("b", 64), Authority: strings.Repeat("c", 64), Epoch: 9,
			WriterKeyID: strings.Repeat("d", 64), DescriptorKeyID: strings.Repeat("e", 64),
			OwnerSession: strings.Repeat("1", 64), Nonce: strings.Repeat("2", 64),
			StartsMS: at.Add(-time.Second).UnixMilli(), ExpiresMS: at.Add(time.Minute).UnixMilli(),
		}}
}

func (f *retirementFixture) trust(expiresAt time.Time) retirementReceiverTrust {
	return retirementReceiverTrust{key: f.public, generation: [16]byte{1}, expiresAt: expiresAt}
}

func (f *retirementFixture) pending(watermark *uint64) *pendingRetirement {
	return newPendingRetirement(f.pin, f.request, watermark, f.trust(f.start.Add(25*time.Second)), f.start,
		f.start.Add(20*time.Second), func() time.Time { return f.now })
}

func (f *retirementFixture) reply(t *testing.T, watermark uint64) retirementReceipt {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(f.public)
	if err != nil {
		t.Fatal("synthetic receiver public key")
	}
	hash := sha256.Sum256(der)
	return retirementReceipt{KeyID: hex.EncodeToString(hash[:]), Binding: f.pin.Binding, Epoch: f.pin.Epoch,
		Authority: f.pin.Authority, RequestID: f.request, Watermark: watermark, State: "revoked"}
}

func signRetirementFixture(t *testing.T, r retirementReceipt, signer ed25519.PrivateKey, domain string) []byte {
	t.Helper()
	// Mirror the Web preimage independently, rather than calling the verifier codec.
	message, err := json.Marshal([]any{domain, r.KeyID, r.Binding, r.Epoch, r.Authority, r.RequestID, r.Watermark, r.State})
	if err != nil {
		t.Fatal("synthetic receiver preimage")
	}
	r.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, message))
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal("synthetic receiver wire")
	}
	return wire
}

func TestFleetDurableRetirementExactReceiptOnlyOnce(t *testing.T) {
	for _, tc := range []struct {
		name      string
		watermark uint64
	}{{"known-zero", 0}, {"known-advanced", 34}, {"safe-integer-ceiling", maxSequence}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRetirementFixture()
			watermark := tc.watermark
			p := f.pending(&watermark)
			if p == nil {
				t.Fatal("known checkpoint rejected")
			}
			r := f.reply(t, watermark)
			wire := signRetirementFixture(t, r, f.fixture, "1sec-local-revoke-v1")
			// The object key order is not part of the signed proof.
			var reordered map[string]json.RawMessage
			if json.Unmarshal(wire, &reordered) != nil {
				t.Fatal("synthetic receiver envelope")
			}
			wire, _ = json.Marshal(reordered)
			alias := *p
			watermark = 1 // The expected checkpoint and key remain fixed.
			f.public[0] ^= byte(1)
			expected := retirementTarget{binding: r.Binding, authority: r.Authority, requestID: r.RequestID, epoch: r.Epoch, watermark: tc.watermark,
				receiverKeyID: r.KeyID, receiverTrustGeneration: [16]byte{1}, receiverTrustExpiresMS: f.start.Add(25 * time.Second).UnixMilli(),
				writerPinCommitment: retirementWriterPinCommitment(f.pin)}
			current := func(_ context.Context, target retirementTarget, mark func(retirementTarget) bool) bool {
				return target == expected && mark(expected)
			}
			result, ok := p.verify(context.Background(), wire, current)
			if !ok || result != (confirmedRetirement{target: expected}) {
				t.Fatal("exact receiver evidence not accepted")
			}
			if result, ok := alias.verify(context.Background(), wire, current); ok || result != (confirmedRetirement{}) {
				t.Fatal("retirement replay emitted confirmation")
			}
		})
	}
}

func TestFleetDurableRetirementRejectsMisboundAndMalformed(t *testing.T) {
	f := newRetirementFixture()
	r := f.reply(t, 0)
	good := signRetirementFixture(t, r, f.fixture, "1sec-local-revoke-v1")
	alt := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)) // Synthetic fixture only.
	invalid := map[string][]byte{
		"wrong-signer":        signRetirementFixture(t, r, alt, "1sec-local-revoke-v1"),
		"ordinary-ack-domain": signRetirementFixture(t, r, f.fixture, "fleet-receipt-lab-v1"),
		"duplicate":           append([]byte(`{"watermark":1,`), good[1:]...),
		"aliased":             bytes.Replace(good, []byte(`"watermark"`), []byte(`"Watermark"`), 1),
		"unreported":          bytes.Replace(good, []byte(`"watermark":0,`), nil, 1),
		"null":                bytes.Replace(good, []byte(`"watermark":0`), []byte(`"watermark":null`), 1),
		"negative":            bytes.Replace(good, []byte(`"watermark":0`), []byte(`"watermark":-1`), 1),
		"string":              bytes.Replace(good, []byte(`"watermark":0`), []byte(`"watermark":"0"`), 1),
		"fractional":          bytes.Replace(good, []byte(`"watermark":0`), []byte(`"watermark":0.0`), 1),
		"unexpected-effect":   append([]byte(`{"effect":"verified",`), good[1:]...),
		"malformed-base64":    append(append([]byte{}, good[:len(good)-2]...), []byte(`="`+"}")...),
		"trailing":            append(append([]byte{}, good...), []byte(`{}`)...),
		"oversize":            append(append([]byte{}, good...), bytes.Repeat([]byte(" "), retirementAckMaxBytes)...),
	}
	for name, mutate := range map[string]func(*retirementReceipt){
		"other-binding":    func(r *retirementReceipt) { r.Binding = strings.Repeat("f", 64) },
		"other-authority":  func(r *retirementReceipt) { r.Authority = strings.Repeat("f", 64) },
		"other-key":        func(r *retirementReceipt) { r.KeyID = strings.Repeat("f", 64) },
		"other-epoch":      func(r *retirementReceipt) { r.Epoch++ },
		"other-request":    func(r *retirementReceipt) { r.RequestID = strings.Repeat("f", 64) },
		"other-checkpoint": func(r *retirementReceipt) { r.Watermark++ },
		"uncommitted":      func(r *retirementReceipt) { r.State = "requested" },
		"effect-not-ack":   func(r *retirementReceipt) { r.State = "effect_verified" },
	} {
		changed := r
		mutate(&changed)
		invalid[name] = signRetirementFixture(t, changed, f.fixture, "1sec-local-revoke-v1")
	}
	zero := uint64(0)
	p := f.pending(&zero)
	if p == nil {
		t.Fatal("fixture gate")
	}
	for name, wire := range invalid {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(wire, good) {
				t.Fatal("unchanged negative fixture")
			}
			fence := func(context.Context, retirementTarget, func(retirementTarget) bool) bool {
				t.Error("unauthenticated data reached native fence")
				return false
			}
			if result, ok := p.verify(context.Background(), wire, fence); ok || result != (confirmedRetirement{}) {
				t.Fatal("wrong receiver evidence accepted")
			}
		})
	}
	if _, ok := p.verify(context.Background(), good, func(_ context.Context, actual retirementTarget, mark func(retirementTarget) bool) bool {
		return mark(actual)
	}); !ok {
		t.Fatal("invalid receipt consumed exact valid attempt")
	}
}

func TestFleetDurableRetirementRequiresIndependentKnownCheckpointAndPin(t *testing.T) {
	f := newRetirementFixture()
	huge := maxSequence + 1
	zero := uint64(0)
	for _, w := range []*uint64{nil, &huge} {
		if f.pending(w) != nil {
			t.Fatal("unknown/unsupported checkpoint armed")
		}
	}
	r := f.reply(t, zero)
	f.pin.WriterKeyID = r.KeyID
	if f.pending(&zero) != nil {
		t.Fatal("writer masquerades as independent receiver")
	}
	f = newRetirementFixture()
	f.pin.DescriptorKeyID = r.KeyID
	if f.pending(&zero) != nil {
		t.Fatal("setup signer masquerades as independent receiver")
	}
	f = newRetirementFixture()
	f.pin.OwnerSession = ""
	if f.pending(&zero) != nil {
		t.Fatal("missing authenticated owner session pin armed")
	}
	f = newRetirementFixture()
	f.now = f.start.Add(-time.Nanosecond)
	if f.pending(&zero) != nil {
		t.Fatal("future intent armed")
	}
}

func TestFleetDurableRetirementCurrentFenceAndDeadline(t *testing.T) {
	zero := uint64(0)
	for _, mode := range []string{"expired-before-fence", "expired-after-wait", "trust-expired-after-wait", "expired-writer", "rewound", "canceled-after-wait", "epoch-replaced", "scope-replaced", "unknown-fence", "no-mark", "double-mark", "uncertain-after-mark"} {
		t.Run(mode, func(t *testing.T) {
			f := newRetirementFixture()
			if mode == "expired-writer" {
				f.pin.ExpiresMS = f.start.Add(2 * time.Second).UnixMilli()
			}
			var p *pendingRetirement
			if mode == "trust-expired-after-wait" {
				p = newPendingRetirement(f.pin, f.request, &zero, f.trust(f.start.Add(time.Second)), f.start, f.start.Add(20*time.Second), func() time.Time { return f.now })
			} else {
				p = f.pending(&zero)
			}
			if p == nil {
				t.Fatal("expected pending record")
			}
			wire := signRetirementFixture(t, f.reply(t, zero), f.fixture, "1sec-local-revoke-v1")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fence := retirementFence(func(_ context.Context, actual retirementTarget, mark func(retirementTarget) bool) bool {
				switch mode {
				case "expired-before-fence":
					t.Error("expired before native fence")
				case "expired-after-wait":
					f.now = f.start.Add(20 * time.Second)
				case "trust-expired-after-wait":
					f.now = f.start.Add(time.Second)
				case "expired-writer":
					f.now = f.start.Add(2 * time.Second)
				case "rewound":
					f.now = f.start.Add(-time.Nanosecond)
				case "canceled-after-wait":
					cancel()
				case "epoch-replaced":
					actual.epoch++
				case "scope-replaced":
					actual.binding = strings.Repeat("f", 64)
				case "no-mark":
					return true
				case "double-mark":
					_ = mark(actual)
				case "uncertain-after-mark":
					_ = mark(actual)
					return false
				}
				return mark(actual)
			})
			if mode == "expired-before-fence" {
				f.now = f.start.Add(20 * time.Second)
			}
			if mode == "unknown-fence" {
				fence = nil
			}
			if result, ok := p.verify(ctx, wire, fence); ok || result != (confirmedRetirement{}) {
				t.Fatal("absent or superseded authority emitted confirmation")
			}
		})
	}
}

func TestFleetDurableRetirementConcurrentAliasCannotReconfirm(t *testing.T) {
	f := newRetirementFixture()
	w := uint64(7)
	p := f.pending(&w)
	if p == nil {
		t.Fatal("expected pending record")
	}
	alias := *p
	wire := signRetirementFixture(t, f.reply(t, w), f.fixture, "1sec-local-revoke-v1")
	var count, claims atomic.Int32
	var work sync.WaitGroup
	fence := func(_ context.Context, expected retirementTarget, mark func(retirementTarget) bool) bool {
		claims.Add(1)
		return mark(expected)
	}
	for _, intent := range []*pendingRetirement{p, &alias} {
		work.Add(1)
		go func() {
			defer work.Done()
			if _, ok := intent.verify(context.Background(), wire, fence); ok {
				count.Add(1)
			}
		}()
	}
	work.Wait()
	if count.Load() != 1 || claims.Load() != 1 {
		t.Fatal("concurrent old epoch double-confirm")
	}
}

func TestFleetDurableRetirementTrustReplacedDuringFence(t *testing.T) {
	for _, mode := range []string{"new-generation-same-key", "new-key", "shorter-trust", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			f := newRetirementFixture()
			w := uint64(0)
			p := f.pending(&w)
			if p == nil {
				t.Fatal("expected current pending checkpoint")
			}
			wire := signRetirementFixture(t, f.reply(t, w), f.fixture, "1sec-local-revoke-v1")
			arrived := make(chan retirementTarget, 1)
			current := make(chan *retirementTarget, 1)
			finished := make(chan bool, 1)
			go func() {
				_, ok := p.verify(context.Background(), wire, func(_ context.Context, want retirementTarget, mark func(retirementTarget) bool) bool {
					arrived <- want
					pinned := <-current
					return pinned != nil && mark(*pinned)
				})
				finished <- ok
			}()
			var next retirementTarget
			select {
			case next = <-arrived:
			case <-finished:
				t.Fatal("receipt never reached the independently current fence")
			}
			switch mode {
			case "new-generation-same-key":
				next.receiverTrustGeneration[0]++
			case "new-key":
				next.receiverKeyID = strings.Repeat("f", 64)
			case "shorter-trust":
				next.receiverTrustExpiresMS--
			case "revoked":
				current <- nil
				if <-finished {
					t.Fatal("revoked receiver trust emitted confirmation")
				}
				return
			}
			current <- &next
			if <-finished {
				t.Fatal("superseded receiver trust emitted confirmation")
			}
		})
	}
}

func TestFleetDurableRetirementRestartRequiresIndependentPendingRecord(t *testing.T) {
	f := newRetirementFixture()
	w := uint64(9)
	prior := f.pending(&w)
	fresh := f.pending(&w) // Simulates recreated verifier memory; not a stored journal.
	if prior == nil || fresh == nil || prior.state == fresh.state {
		t.Fatal("two independent pending-verifier instances expected")
	}
	wire := signRetirementFixture(t, f.reply(t, w), f.fixture, "1sec-local-revoke-v1")
	if _, ok := prior.verify(context.Background(), wire, func(_ context.Context, want retirementTarget, mark func(retirementTarget) bool) bool {
		return mark(want)
	}); !ok {
		t.Fatal("first synthetic admission was not exercised")
	}

	looked := false
	alreadyConsumed := func(_ context.Context, current retirementTarget, mark func(retirementTarget) bool) bool {
		looked = current == prior.state.target
		return false // Retained terminal or absent: no pending mark from trusted host.
	}
	if got, ok := fresh.verify(context.Background(), wire, alreadyConsumed); ok || got != (confirmedRetirement{}) || !looked {
		t.Fatal("reconstructed verifier bypassed the external pending-record requirement")
	}

	// Even with the same public key and nonce, a new generation cannot consume
	// the original journal's pending record as its own. Genuine hosts must also
	// reject reusing the request ID when they reserve a new intent.
	trust := f.trust(f.start.Add(25 * time.Second))
	trust.generation[0]++
	reused := newPendingRetirement(f.pin, f.request, &w, trust, f.start, f.start.Add(20*time.Second), func() time.Time { return f.now })
	if reused == nil {
		t.Fatal("expected independent verifier construction")
	}
	if _, ok := reused.verify(context.Background(), wire, func(_ context.Context, _ retirementTarget, mark func(retirementTarget) bool) bool {
		return mark(prior.state.target)
	}); ok {
		t.Fatal("recreated verifier accepted a stale receiver generation's pending record")
	}
}

func TestFleetDurableRetirementMissingTrustGenerationDoesNotArm(t *testing.T) {
	f := newRetirementFixture()
	w := uint64(0)
	trust := f.trust(f.start.Add(10 * time.Second))
	trust.generation = [16]byte{}
	if newPendingRetirement(f.pin, f.request, &w, trust, f.start, f.start.Add(20*time.Second), func() time.Time { return f.now }) != nil {
		t.Fatal("receiver trust without active generation armed")
	}
}
