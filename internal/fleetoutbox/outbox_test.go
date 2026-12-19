package fleetoutbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Deliberately process-local and transactional. It never touches real alerts,
// stored credentials, the network, system files, or an actual receiver.
type labStore struct {
	mu         sync.Mutex
	active     consent
	j          journal
	failCommit bool
}

func (m *labStore) tryTx(c consent, at time.Time, mutate func(*journal) bool) bool {
	if !m.mu.TryLock() {
		return false
	}
	defer m.mu.Unlock()
	if c != m.active || !m.active.live(at) {
		return false
	}
	next := m.j
	next.rows = append([]item(nil), m.j.rows...)
	next.seenRefs = append([]string(nil), m.j.seenRefs...)
	if !mutate(&next) {
		return false
	}
	if m.failCommit {
		m.failCommit = false
		return false
	}
	m.j = next
	return true
}

type lab struct {
	s      *spool
	store  *labStore
	now    time.Time
	grant  consent
	signer ed25519.PrivateKey
}

func fixture(t *testing.T) *lab {
	t.Helper()
	seed := [ed25519.SeedSize]byte{23}
	f := &lab{now: time.Date(2026, 12, 16, 0, 22, 11, 0, time.UTC), signer: ed25519.NewKeyFromSeed(seed[:])}
	f.grant = consent{
		scope:     grantScope{tenant: "example", instance: "isolated", grant: "sample", operator: "fixture-writer", permission: "fleet.alerts.write", epoch: 1},
		enabledAt: f.now.Add(-time.Minute), expiresAt: f.now.Add(time.Hour), engine: true, account: true,
	}
	f.store = &labStore{active: f.grant}
	f.s = newSpool(f.grant, [32]byte{71}, f.signer.Public().(ed25519.PublicKey), f.store, func() time.Time { return f.now })
	if f.s == nil {
		t.Fatal("fictional writer could not initialize")
	}
	return f
}

func (l *lab) alert(id string, at time.Time) *core.Alert {
	return &core.Alert{ID: id, Timestamp: at, Module: "auth_fortress", Type: "brute_force", Severity: core.SeverityHigh,
		Title: "fictional sensitive preview", Description: "fictional-user 192.0.2.4 https://invalid.example/p",
		EventIDs: []string{"fictional-event"}, Metadata: map[string]any{"token": "fictional-not-a-key"}}
}

func (l *lab) sign(b batch) receipt {
	r := receipt{KeyID: l.s.keyID, Binding: l.s.binding, Epoch: l.grant.scope.epoch, First: b.first, Last: b.last, Digest: b.digest, Watermark: b.last}
	r.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(l.signer, receiptBytes(r)))
	return r
}

func TestFleetConsentAndProjectionDoNotReplayOrLeakRawAlerts(t *testing.T) {
	l := fixture(t)
	for _, setter := range []func(*consent){func(c *consent) { c.engine = false }, func(c *consent) { c.account = false },
		func(c *consent) { c.scope.operator = "" }, func(c *consent) { c.scope.permission = "read" }} {
		c := l.grant
		setter(&c)
		if s := newSpool(c, [32]byte{11}, l.signer.Public().(ed25519.PublicKey), l.store, func() time.Time { return l.now }); s != nil {
			t.Fatal("an incomplete or broad consent started a writer")
		}
	}
	a := l.alert("fictional-old-id", l.grant.enabledAt.Add(-time.Nanosecond))
	if l.s.tryAlert(a) != offerIgnored || l.store.j.assigned != 0 {
		t.Fatal("pre-consent history took a sequence or survived")
	}
	a = l.alert("fictional-current-id", l.now)
	a.Sensor = &core.SensorEvidence{SensorID: "fictional-unverified-sensor", Signature: "ignored"}
	if l.s.tryAlert(a) != offerQueued || l.s.tryAlert(a) != offerIgnored {
		t.Fatal("optional current alert was not a deduplicated observation")
	}
	if got := l.s.tryResponse(&core.ResponseRecord{ID: "other-ref", AlertID: "unknown-existing", Action: core.ActionBlockIP,
		Status: core.ActionStatusSuccess, Timestamp: l.now}); got != offerIgnored {
		t.Fatal("unbound historical response created a timeline item")
	}
	r := &core.ResponseRecord{ID: "fictional-response-id", AlertID: a.ID, Action: core.ActionBlockIP, Status: core.ActionStatusSuccess,
		Timestamp: l.now, Target: "192.0.2.4", Details: "held for approval: fictional-approval", Error: "fictional-internal-error"}
	if l.s.tryResponse(r) != offerQueued {
		t.Fatal("typed executed receipt did not queue")
	}
	b, ok := l.s.prepare()
	if !ok || b.first != 1 || b.last != 2 || strings.Contains(b.body, "fictional") || strings.Contains(b.body, "192.0.2.") ||
		strings.Contains(b.body, "https:") || !strings.Contains(b.body, `"observation_only":true`) ||
		!strings.Contains(b.body, `"execution":"executed","effect":"unverified"`) || a.Description == "" {
		t.Fatal("raw identifiers/data spilled or command success was presented as prevention")
	}
	if !l.s.accept(l.sign(b)) || l.s.tryResponse(r) != offerIgnored || l.store.j.assigned != 2 {
		t.Fatal("recent acknowledged response was accepted a second time")
	}
	l.store.active.scope.epoch++
	if _, ok := l.s.prepare(); ok || l.s.accept(l.sign(b)) || l.s.tryAlert(l.alert("after-revoke", l.now)) != offerUnavailable {
		t.Fatal("old epoch could still queue, hand off or acknowledge")
	}
}

func TestFleetBoundedOldestFirstGapAndReceiptReplay(t *testing.T) {
	l := fixture(t)
	for i := 0; i < spoolLimit; i++ {
		id := strings.Repeat("a", i+1)
		if l.s.tryAlert(l.alert(id, l.now)) != offerQueued {
			t.Fatal("bounded spool rejected a valid initial row")
		}
	}
	for _, id := range []string{"overflow-a", "overflow-b"} {
		if l.s.tryAlert(l.alert(id, l.now)) != offerLoss {
			t.Fatal("overflow was not accounted for")
		}
	}
	if len(l.store.j.rows) != spoolLimit || l.store.j.lossFirst != spoolLimit+1 || l.store.j.lossLast != spoolLimit+2 {
		t.Fatal("memory or loss span is unbounded/wrong")
	}
	b, ok := l.s.prepare()
	if !ok || b.first != 1 || b.last != batchLimit {
		t.Fatal("not draining oldest first")
	}
	retry, ok := l.s.prepare()
	if !ok || retry != b {
		t.Fatal("retry did not preserve exact frame")
	}
	l.store.failCommit = true
	if l.s.accept(l.sign(b)) || l.store.j.acked != 0 {
		t.Fatal("torn checkpoint dropped unacknowledged rows")
	}
	if retry, ok := l.s.prepare(); !ok || retry != b {
		t.Fatal("retry after rollback changed content")
	}
	rcpt := l.sign(b)
	for _, mutate := range []func(*receipt){func(r *receipt) { r.Binding = strings.Repeat("a", 64) }, func(r *receipt) { r.Epoch++ },
		func(r *receipt) { r.Watermark++ }, func(r *receipt) { r.Digest = strings.Repeat("c", 64) }, func(r *receipt) { r.Signature += "=" }} {
		bad := rcpt
		mutate(&bad)
		if l.s.accept(bad) || l.store.j.acked != 0 {
			t.Fatal("invalid receipt advanced the queue")
		}
	}
	if !l.s.accept(rcpt) || l.store.j.acked != batchLimit {
		t.Fatal("matching acknowledgement failed")
	}
	if !l.s.accept(rcpt) || l.store.j.acked != batchLimit {
		t.Fatal("replaying the acknowledgement changed the checkpoint")
	}
	var final batch
	for l.store.j.acked < spoolLimit+2 {
		b, ok := l.s.prepare()
		if !ok || !l.s.accept(l.sign(b)) {
			t.Fatal("loss span did not drain")
		}
		final = b
	}
	if !strings.Contains(final.body, `"first_seq":33,"last_seq":34,"reason":"spool_full"`) {
		t.Fatal("overflow could masquerade as uninterrupted coverage")
	}
}

func TestFleetExpiryBeforeAndAfterPendingNeverRenumbers(t *testing.T) {
	l := fixture(t)
	l.s.tryAlert(l.alert("first", l.now))
	b, ok := l.s.prepare()
	if !ok {
		t.Fatal("could not freeze first send")
	}
	sends := 0
	if l.s.deliver(b, func(sent batch) (receipt, bool) {
		if sent != b {
			t.Fatal("transport admission changed the frozen frame")
		}
		sends++
		return receipt{}, false // the body was admitted, but the receipt was lost
	}) || sends != 1 || !l.store.j.pending.submissionAdmitted || l.store.j.acked != 0 {
		t.Fatal("lost receipt must leave one admitted frame unresolved")
	}
	l.now = l.now.Add(retention + time.Second)
	if _, ok := l.s.prepare(); ok || len(l.store.j.rows) != 0 || !l.store.j.pending.expired || l.store.j.acked != 0 {
		t.Fatal("expired pending payload could be resent or its unresolved range reused")
	}
	p := l.store.j.pending
	if p.first != b.first || p.last != b.last || p.digest != b.digest || !p.submissionAdmitted {
		t.Fatal("purging the expired body discarded its unresolved range or digest")
	}
	if l.s.deliver(b, func(batch) (receipt, bool) {
		t.Fatal("an expired admitted body was handed back to transport")
		return receipt{}, false
	}) {
		t.Fatal("expired admitted body was unexpectedly delivered")
	}
	if !l.s.accept(l.sign(b)) {
		t.Fatal("matching receipt did not resolve possibly committed payload")
	}
	l.s.tryAlert(l.alert("second", l.now))
	l.now = l.now.Add(retention + time.Second)
	next, ok := l.s.prepare()
	if !ok || next.first != 2 || !strings.Contains(next.body, `"kind":"gap","seq":2,"first_seq":2,"last_seq":2,"reason":"expired"`) {
		t.Fatal("unsent expiry was not represented in sequence order")
	}
}

func TestFleetBusyTransactionDoesNotWaitForDetection(t *testing.T) {
	l := fixture(t)
	l.store.mu.Lock()
	defer l.store.mu.Unlock()
	pipe := core.NewAlertPipeline(zerolog.Nop(), 4)
	a := l.alert("current-safe-alert", l.now)
	var result offerResult
	pipe.AddHandler(func(a *core.Alert) { result = l.s.tryAlert(a) })
	pipe.Process(a)
	if pipe.Count() != 1 || result != offerUnavailable || l.store.j.assigned != 0 {
		t.Fatal("optional busy sender affected detection or invented completeness")
	}
}

func TestFleetVerifiedWebVectorIsReviewOnly(t *testing.T) {
	body := `[{"kind":"alert","seq":1,"ref":"a_00000000000000000000000000000001","observed_at":"2026-12-16T00:22:00Z","detector":"auth_fortress","category":"sign_in","severity":"HIGH","source":"engine","observation_only":false},{"kind":"response","seq":2,"ref":"r_22222222222222222222222222222222","observed_at":"2026-12-16T00:22:00Z","alert_ref":"a_00000000000000000000000000000001","action":"challenge_sign_in","decision":"eligible","execution":"executed","effect":"unverified"},{"kind":"gap","seq":4,"first_seq":3,"last_seq":4,"reason":"expired"},{"kind":"alert","seq":5,"ref":"a_00000000000000000000000000000005","observed_at":"2026-12-16T00:28:00Z","detector":"ransomware","category":"outbound_transfer","severity":"CRITICAL","source":"sensor","observation_only":true},{"kind":"alert","seq":6,"ref":"a_00000000000000000000000000000006","observed_at":"2026-12-16T00:29:00Z","detector":"runtime_watcher","category":"workload","severity":"MEDIUM","source":"engine","observation_only":false}]`
	const digest = "71da95704ad081aa7a0ddc3859b9d8af1a054b182891fc90382ecf4e4c6de612"
	raw := sha256.Sum256([]byte(body))
	spki, _ := base64.StdEncoding.DecodeString("MCowBQYDK2VwAyEA0tHSd/qX8e03z14OGG68LYulzvZ3qaGK2NQBju3zs8s=")
	key := ed25519.PublicKey(spki[len(spki)-ed25519.PublicKeySize:])
	keyID := digestHex(spki)
	binding := scopeBinding(grantScope{tenant: "example", instance: "isolated", grant: "sample"})
	r := receipt{KeyID: keyID, Binding: binding, Epoch: 1, First: 1, Last: 6, Digest: digest, Watermark: 6,
		Signature: "CEMdQLx0iqrDUdu_sq9_-CsXO7VyTkbpOpnGcVneBspMqIUhG_RjCeiRQIZ28NXrTkpizSlQm6L3sU033ymBDw"}
	if digest != hex.EncodeToString(raw[:]) || keyID != "a491e6aa2313d73f07e8abcbe6416c1c03c8c2e3869047ad9604027cc5c76ae8" ||
		binding != "722835daf8dc60b6bd297d0cdf3ed4b3e6367aa82a2c322d5f14dc3eeaf7aa5a" || !validSignature(key, r) {
		t.Fatal("private receipt encoding disagrees with the supplied synthetic comparison")
	}
}

func TestFleetIndependentObserverProofNeverPromotesSenderEffect(t *testing.T) {
	l := fixture(t)
	expected := effectBinding{
		scope: l.grant.scope, alertRef: l.s.ref("a_", "example"), responseRef: l.s.ref("r_", "response"), action: "deny_export",
		attempt: observerID{1}, targetGeneration: observerID{2}, executor: observerID{3}, actionAt: l.now,
	}
	seen := effectObservation{binding: expected, observer: observerID{7}, observedAt: l.now, result: effectPrevented, bytesKnown: true}
	verify := func(o effectObservation) bool { return o.observer == (observerID{7}) }
	if got := compareObservation(l.grant, expected, seen, l.now, verify); got != effectPrevented {
		t.Fatal("separately authorized matching zero-byte proof missing")
	}
	for _, change := range []func(*effectObservation){
		func(o *effectObservation) { o.observer = expected.executor },
		func(o *effectObservation) { o.observer = observerID{8} },
		func(o *effectObservation) { o.binding.scope.epoch++ },
		func(o *effectObservation) { o.binding.attempt = observerID{9} },
		func(o *effectObservation) { o.binding.targetGeneration = observerID{9} },
		func(o *effectObservation) { o.binding.action = "different-action" },
		func(o *effectObservation) { o.binding.alertRef = l.s.ref("a_", "different-alert") },
		func(o *effectObservation) { o.binding.responseRef = l.s.ref("r_", "different-response") },
		func(o *effectObservation) { o.observedAt = l.now.Add(time.Second) },
		func(o *effectObservation) { o.bytesKnown = false },
		func(o *effectObservation) { o.receivedBytes = 1 },
	} {
		bad := seen
		change(&bad)
		if compareObservation(l.grant, expected, bad, l.now, verify) != effectUnverified {
			t.Fatal("stale/swapped/untrusted proof verified")
		}
	}
	if compareObservation(l.grant, expected, seen, l.now.Add(2*time.Minute+time.Second), verify) != effectUnverified {
		t.Fatal("old observer evidence looked current")
	}
	partial := seen
	partial.result, partial.bytesKnown = effectPartial, false
	contradicted := seen
	contradicted.result, contradicted.receivedBytes = effectContradicted, 8
	if compareObservation(l.grant, expected, partial, l.now, verify) != effectPartial ||
		compareObservation(l.grant, expected, contradicted, l.now, verify) != effectContradicted ||
		(item{kind: "response", execution: "executed"}).wire().Effect != "unverified" {
		t.Fatal("partial/continued delivery became verified prevention, or entered public sender field")
	}
}

func TestFleetFinalCutoffAndLostReplyCannotAdvanceWrongBatch(t *testing.T) {
	l := fixture(t)
	l.s.tryAlert(l.alert("first", l.now))
	b, ok := l.s.prepare()
	if !ok {
		t.Fatal("did not prepare first batch")
	}
	count := 0
	fake := func(sent batch) (receipt, bool) {
		count++
		if !l.store.mu.TryLock() {
			t.Fatal("outbox transaction was held across the synthetic send")
		}
		l.store.mu.Unlock()
		return l.sign(sent), true
	}
	tampered := b
	tampered.body += " "
	if l.s.deliver(tampered, fake) || count != 0 || l.store.j.acked != 0 {
		t.Fatal("changed bytes crossed the final fence")
	}
	l.store.active.scope.tenant = "another-tenant"
	if l.s.deliver(b, fake) || count != 0 {
		t.Fatal("other tenant acquired pending bytes")
	}
	l.store.active = l.grant
	if !l.s.deliver(b, fake) || count != 1 || l.store.j.acked != 1 {
		t.Fatal("exact current batch did not receive an acknowledgement")
	}
	prior := l.sign(b)
	l.s.tryAlert(l.alert("second", l.now))
	b, ok = l.s.prepare()
	if !ok {
		t.Fatal("did not prepare next batch")
	}
	if l.s.deliver(b, func(batch) (receipt, bool) { return prior, true }) || l.store.j.acked != 1 {
		t.Fatal("old receipt was accepted as the next send")
	}
	if l.s.deliver(b, func(candidate batch) (receipt, bool) {
		l.store.active.scope.epoch++
		return l.sign(candidate), true
	}) || l.store.j.acked != 1 {
		t.Fatal("in-flight revocation advanced the local checkpoint")
	}
}

func TestFleetGrantEpochChangesOpaqueReferences(t *testing.T) {
	l := fixture(t)
	next := l.grant
	next.scope.epoch++
	other := newSpool(next, l.s.refKey, l.signer.Public().(ed25519.PublicKey), l.store, func() time.Time { return l.now })
	if other == nil || other.ref("a_", "same-alert") == l.s.ref("a_", "same-alert") {
		t.Fatal("a reused local ID or salt linked old and new grant epochs")
	}
}

func TestFleetJournalCannotCrossInstalledConsentOrEpoch(t *testing.T) {
	l := fixture(t)
	l.s.tryAlert(l.alert("old-pending", l.now))
	old, ok := l.s.prepare()
	if !ok {
		t.Fatal("fixture did not queue old pending bytes")
	}
	for _, change := range []func(*consent){
		func(c *consent) { c.scope.epoch++ },
		func(c *consent) { c.scope.tenant = "different-tenant" },
		func(c *consent) { c.scope.instance = "different-install" },
		func(c *consent) { c.scope.grant = "different-grant" },
		func(c *consent) { c.scope.operator = "different-owner" },
		func(c *consent) { c.enabledAt = c.enabledAt.Add(time.Second) },
	} {
		next := l.grant
		change(&next)
		l.store.active = next
		other := newSpool(next, l.s.refKey, l.signer.Public().(ed25519.PublicKey), l.store, func() time.Time { return l.now })
		if other == nil {
			t.Fatal("test must exercise a different currently valid consent")
		}
		if _, ok := other.prepare(); ok || other.tryAlert(l.alert("new-while-reused", l.now)) != offerUnavailable ||
			other.accept(l.sign(old)) || other.deliver(old, func(batch) (receipt, bool) { t.Fatal("old-grant bytes crossed the new grant"); return receipt{}, false }) ||
			l.store.j.assigned != 1 || l.store.j.acked != 0 {
			t.Fatal("a reused journal crossed named consent scope or generation")
		}
	}
	next := l.grant
	next.scope.epoch++
	fresh := &labStore{active: next}
	newEpoch := newSpool(next, l.s.refKey, l.signer.Public().(ed25519.PublicKey), fresh, func() time.Time { return l.now })
	if newEpoch.tryAlert(l.alert("fresh-epoch", l.now)) != offerQueued {
		t.Fatal("fresh journal could not enroll exact new grant")
	}
	current, ok := newEpoch.prepare()
	if !ok || current.first != 1 || current.last != 1 || current.digest == old.digest || newEpoch.accept(l.sign(old)) {
		t.Fatal("fresh epoch did not start an independent sequence or reused the old receipt")
	}
	unownedDirty := &labStore{active: next, j: journal{assigned: 1}}
	dirty := newSpool(next, l.s.refKey, l.signer.Public().(ed25519.PublicKey), unownedDirty, func() time.Time { return l.now })
	if _, ok := dirty.prepare(); ok || dirty.tryAlert(l.alert("cannot-adopt", l.now)) != offerUnavailable {
		t.Fatal("unowned nonempty journal was adopted")
	}
}
