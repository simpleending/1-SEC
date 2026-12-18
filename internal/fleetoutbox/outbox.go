package fleetoutbox

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"time"
)

const (
	spoolLimit         = 32
	batchLimit         = 8
	batchBytes         = 8192
	retention          = 10 * time.Minute
	maxSequence uint64 = 1<<53 - 1
)

type grantScope struct {
	tenant, instance, grant, operator, permission string
	epoch                                         uint64
}
type consent struct {
	scope                grantScope
	enabledAt, expiresAt time.Time
	engine, account      bool
}

func safeLabel(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func (c consent) live(now time.Time) bool {
	s := c.scope
	return c.engine && c.account && s.permission == "fleet.alerts.write" && s.epoch > 0 && s.epoch <= maxSequence &&
		safeLabel(s.tenant) && safeLabel(s.instance) && safeLabel(s.grant) && safeLabel(s.operator) &&
		c.enabledAt.Year() >= 1970 && c.expiresAt.Year() <= 9999 && c.expiresAt.After(c.enabledAt) &&
		!now.Before(c.enabledAt) && now.Before(c.expiresAt)
}

// The prototype requires nonblocking, in-memory, epoch-fenced transactions.
// No file/database/service implementation is supplied. A real durable backend
// must sit behind bounded asynchronous staging, never a detector callback.
type journalStore interface {
	tryTx(consent, time.Time, func(*journal) bool) bool
}

type journal struct {
	owner               consent
	assigned, acked     uint64
	rows                []item
	lossFirst, lossLast uint64
	seenRefs            []string
	pending             pendingBatch
	lastReceipt         receipt
}
type pendingBatch struct {
	first, last        uint64
	count              int
	digest             string
	expired            bool
	submissionAdmitted bool // local fence only; never evidence of peer delivery
}
type batch struct {
	first, last  uint64
	digest, body string
}

type offerResult uint8

const (
	offerUnavailable offerResult = iota // denied/busy: no durable position allocated
	offerIgnored
	offerQueued
	offerLoss // admitted, represented by an explicit bounded gap
)

type spool struct {
	grant          consent
	refKey         [32]byte
	key            ed25519.PublicKey
	keyID, binding string
	store          journalStore
	now            func() time.Time
}

func newSpool(c consent, refKey [32]byte, key ed25519.PublicKey, store journalStore, now func() time.Time) *spool {
	if store == nil || now == nil || !c.live(now()) || refKey == ([32]byte{}) || len(key) != ed25519.PublicKeySize {
		return nil
	}
	key = append(ed25519.PublicKey(nil), key...)
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil
	}
	return &spool{c, refKey, key, digestHex(spki), scopeBinding(c.scope), store, now}
}

// A current permission gate and a stored journal owner are distinct. Backends
// may accidentally hand the new writer an old journal after a consent change.
// Bind only an entirely empty journal; never relabel old rows or digests.
func (s *spool) transact(now time.Time, apply func(*journal) bool) bool {
	return s.store.tryTx(s.grant, now, func(j *journal) bool {
		if j == nil {
			return false
		}
		if j.owner == (consent{}) {
			if j.assigned != 0 || j.acked != 0 || len(j.rows) != 0 || len(j.seenRefs) != 0 ||
				j.lossFirst != 0 || j.lossLast != 0 || j.pending != (pendingBatch{}) || j.lastReceipt != (receipt{}) {
				return false
			}
			j.owner = s.grant
		}
		if j.owner != s.grant {
			return false
		}
		return apply(j)
	})
}

func (s *spool) append(when time.Time, r item) offerResult {
	now := s.now().UTC()
	// Require a current source timestamp, not file-export replay or a caller
	// suggested stamp. A delayed source outside retention is not admitted.
	if !s.grant.live(now) || when.Before(s.grant.enabledAt) || when.After(now) ||
		!now.Before(when.Add(retention)) || when.Year() < 1970 || when.Year() > 9999 {
		return offerIgnored
	}
	result := offerIgnored
	if !s.transact(now, func(j *journal) bool {
		if j.assigned >= maxSequence {
			result = offerUnavailable
			return true
		}
		isResponse := r.kind == "response"
		hasAlert := !isResponse
		for _, old := range j.rows {
			if old.ref == r.ref {
				return true
			}
			if old.kind == "alert" && old.ref == r.alertRef {
				hasAlert = true
			}
		}
		for _, ref := range j.seenRefs {
			if ref == r.ref {
				return true
			}
			if ref == r.alertRef {
				hasAlert = true
			}
		}
		if !hasAlert {
			return true
		}
		j.assigned++
		if len(j.rows) >= spoolLimit || j.lossFirst != 0 {
			if j.lossFirst == 0 {
				j.lossFirst = j.assigned
			}
			j.lossLast = j.assigned
			result = offerLoss
			return true
		}
		r.seq, r.when = j.assigned, when.UTC()
		j.rows = append(j.rows, r)
		result = offerQueued
		return true
	}) {
		return offerUnavailable
	}
	return result
}

func (j *journal) materializeLoss() {
	if j.lossFirst != 0 && len(j.rows) < spoolLimit {
		j.rows = append(j.rows, gap(j.lossFirst, j.lossLast, "spool_full"))
		j.lossFirst, j.lossLast = 0, 0
	}
}

func (j *journal) expireUnsent(now time.Time) {
	out := make([]item, 0, len(j.rows))
	for _, r := range j.rows {
		if r.kind != "gap" && !now.Before(r.when.Add(retention)) {
			if len(out) > 0 && out[len(out)-1].reason == "expired" && out[len(out)-1].seq+1 == r.seq {
				out[len(out)-1].seq = r.seq
			} else {
				out = append(out, gap(r.seq, r.seq, "expired"))
			}
		} else {
			out = append(out, r)
		}
	}
	j.rows = out
}

func (j *journal) discardPrefix(n int) {
	j.rows = append([]item(nil), j.rows[n:]...)
}

func (s *spool) prepare() (batch, bool) {
	return s.prepareFrame(false)
}

func (s *spool) prepareFrame(onlyUnadmitted bool) (batch, bool) {
	if s == nil {
		return batch{}, false
	}
	now := s.now().UTC()
	var out batch
	if !s.transact(now, func(j *journal) bool {
		p := &j.pending
		if p.first != 0 {
			var consistent bool
			out, consistent = j.pendingFrame(now)
			if !consistent || p.first != 0 {
				if onlyUnadmitted && p.submissionAdmitted {
					out = batch{}
				}
				return consistent
			}
			// An expired frame never admitted to transport was replaced by
			// gaps at its original positions and can be prepared anew.
		}
		j.expireUnsent(now)
		j.materializeLoss()
		if len(j.rows) == 0 {
			return true
		}
		n := min(batchLimit, len(j.rows))
		for _, r := range j.rows[:n] {
			if r.kind != "gap" && now.Before(r.when) {
				return false
			}
		}
		b, ok := encodeRows(j.rows[:n], j.acked)
		if !ok {
			return false
		}
		*p = pendingBatch{first: b.first, last: b.last, count: n, digest: b.digest}
		out = b
		return true
	}) {
		return batch{}, false
	}
	return out, out.first != 0
}

func encodeRows(rows []item, after uint64) (batch, bool) {
	if len(rows) == 0 || len(rows) > batchLimit || after >= maxSequence {
		return batch{}, false
	}
	wire := make([]wireItem, 0, len(rows))
	next := after + 1
	for _, r := range rows {
		if r.seq < next || r.seq > maxSequence || (r.kind != "gap" && r.seq != next) || (r.kind == "gap" && r.first != next) {
			return batch{}, false
		}
		wire = append(wire, r.wire())
		next = r.seq + 1
	}
	body, err := json.Marshal(wire)
	if err != nil || len(body) > batchBytes {
		return batch{}, false
	}
	return batch{first: after + 1, last: next - 1, digest: digestHex(body), body: string(body)}, true
}

func (j *journal) pendingFrame(now time.Time) (batch, bool) {
	p := &j.pending
	if p.first == 0 || p.expired {
		return batch{}, true
	}
	if p.count <= 0 || p.count > len(j.rows) {
		return batch{}, false
	}
	for _, r := range j.rows[:p.count] {
		if r.kind != "gap" && now.Before(r.when) {
			return batch{}, false
		}
		if r.kind != "gap" && !now.Before(r.when.Add(retention)) {
			if !p.submissionAdmitted {
				// No transport admission means no peer could have committed
				// this frame. Expire the unsent rows without losing positions.
				*p = pendingBatch{}
				j.expireUnsent(now)
				return batch{}, true
			}
			// It may already have committed remotely. Purge its body
			// but keep the binding; never reuse the sequence range.
			j.discardPrefix(p.count)
			p.count, p.expired = 0, true
			return batch{}, true
		}
	}
	b, ok := encodeRows(j.rows[:p.count], j.acked)
	if !ok || b.first != p.first || b.last != p.last || b.digest != p.digest {
		return batch{}, false
	}
	return b, true
}

// The trusted sender admits a frame synchronously, after local preflight and
// immediately before transport. The context predicate must be local and bounded.
type fleetFrameAdmission func(stillCurrent func() bool) bool

func (s *spool) deliver(candidate batch, send func(batch) (receipt, bool)) bool {
	if send == nil {
		return false
	}
	return s.deliverFenced(candidate, func(b batch, admit fleetFrameAdmission) (receipt, bool) {
		if !admit(func() bool { return true }) {
			return receipt{}, false
		}
		return send(b)
	}, s.accept)
}

func (s *spool) deliverFenced(candidate batch, send func(batch, fleetFrameAdmission) (receipt, bool), accept func(receipt) bool) bool {
	if s == nil || send == nil || accept == nil || candidate.first == 0 || len(candidate.body) > batchBytes {
		return false
	}
	admitted := false
	r, received := send(candidate, func(stillCurrent func() bool) bool {
		if admitted || stillCurrent == nil {
			return false
		}
		now := s.now().UTC()
		var permitted bool
		admitted = s.transact(now, func(j *journal) bool {
			current, consistent := j.pendingFrame(now)
			permitted = consistent && current == candidate && !j.pending.submissionAdmitted && stillCurrent()
			if permitted {
				j.pending.submissionAdmitted = true
			}
			return consistent
		}) && permitted
		return admitted
	})
	// No lock spans transport. Once admitted, even an ambiguous reply stays
	// parked for digest-only recovery; the receiver fences its own commit.
	return admitted && received && r.First == candidate.first && r.Last == candidate.last && r.Digest == candidate.digest && accept(r)
}
