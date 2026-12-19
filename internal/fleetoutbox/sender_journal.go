package fleetoutbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/1sec-project/1sec/internal/core"
)

// Fixed-size, digest-only checkpoint for one independently owned writer epoch.
// It has no authority and contains no telemetry, key, request or replayable signature.
// The provisioner must CREATE_NEW, persist the directory and prevent removal, snapshot
// rollback and replacement. Opening, including after a crash, never creates or repairs.
// Both physical slots are provisioned. Even the revision-zero genesis records must
// have valid position-specific check bytes; unwritten or ambiguous bytes mean unknown.
// V1 was never installed; a possibly used V1 record must not be rearmed as empty.
const senderMagic = "1SEC-FLEET-SENDER-V2\n"
const senderSlotLen = 4*8 + 3*sha256.Size
const senderHeadLen = len(senderMagic) + sha256.Size + 8
const senderFileLen = senderHeadLen + 2*senderSlotLen

type senderCheckpoint struct {
	Version, Ack, First, Last uint64
	Digest, Proof             [sha256.Size]byte
}
type senderJournal struct {
	root  *os.Root
	id    [sha256.Size]byte
	grant consent
	keyID string
	// Native registry, original owner, account, grant epoch and time cutoff. Called only
	// with bounded memory work. Never hold an authority lock across filesystem I/O.
	fence func(context.Context, func() bool) bool
}

func digestSenderID(id [32]byte) string { return hex.EncodeToString(id[:]) }

func virginSenderBytes(id [32]byte, cutoffMS int64) []byte {
	if id == ([32]byte{}) || cutoffMS <= 0 {
		return nil
	}
	b := make([]byte, senderFileLen)
	copy(b, senderMagic)
	copy(b[len(senderMagic):senderHeadLen-8], id[:])
	binary.BigEndian.PutUint64(b[senderHeadLen-8:senderHeadLen], uint64(cutoffMS))
	for i := 0; i < 2; i++ {
		copy(b[senderHeadLen+i*senderSlotLen:], senderSlot(senderCheckpoint{}, id, cutoffMS, i))
	}
	return b
}
func (p senderCheckpoint) reserved() bool { return p.Version >= 2 && p.Version%2 == 0 }
func (p senderCheckpoint) valid() bool {
	if p.Version <= 1 {
		return p == (senderCheckpoint{Version: p.Version})
	}
	if p.Version > 2*maxSequence+1 || p.First == 0 || p.Last < p.First || p.Last > maxSequence || p.Digest == ([32]byte{}) {
		return false
	}
	if p.reserved() {
		return p.Ack == p.First-1 && p.Proof == ([32]byte{})
	}
	return p.Ack == p.Last && p.Proof != ([32]byte{})
}
func senderFollows(a, b senderCheckpoint) bool {
	if !a.valid() || !b.valid() || b.Version != a.Version+1 {
		return false
	}
	if a.Version == 0 {
		return b.Version == 1
	}
	if b.reserved() {
		return b.Ack == a.Ack
	}
	return a.First == b.First && a.Last == b.Last && a.Digest == b.Digest
}
func senderSlot(p senderCheckpoint, id [32]byte, cutoffMS int64, position int) []byte {
	if cutoffMS <= 0 {
		return nil
	}
	var slot byte
	switch position {
	case 0:
		slot = 0
	case 1:
		slot = 1
	default:
		return nil
	}
	b := make([]byte, senderSlotLen)
	for i, n := range []uint64{p.Version, p.Ack, p.First, p.Last} {
		binary.BigEndian.PutUint64(b[8*i:], n)
	}
	copy(b[32:64], p.Digest[:])
	copy(b[64:96], p.Proof[:])
	h := sha256.New()
	h.Write([]byte(senderMagic))
	h.Write(id[:])
	var bounds [9]byte
	binary.BigEndian.PutUint64(bounds[:8], uint64(cutoffMS))
	bounds[8] = slot
	h.Write(bounds[:])
	h.Write(b[:96])
	copy(b[96:], h.Sum(nil))
	return b
}
func loadSender(f *os.File, id [32]byte, cutoffMS int64) (senderCheckpoint, bool) {
	var z senderCheckpoint
	st, e := f.Stat()
	if e != nil || st.Size() != int64(senderFileLen) {
		return z, false
	}
	var b [senderFileLen]byte
	n, e := f.ReadAt(b[:], 0)
	if e != nil || n != len(b) || string(b[:len(senderMagic)]) != senderMagic || !bytes.Equal(b[len(senderMagic):senderHeadLen-8], id[:]) || cutoffMS <= 0 || binary.BigEndian.Uint64(b[senderHeadLen-8:senderHeadLen]) != uint64(cutoffMS) {
		return z, false
	}
	var slots [2]senderCheckpoint
	for i := range slots {
		row := b[senderHeadLen+i*senderSlotLen : senderHeadLen+(i+1)*senderSlotLen]
		p := senderCheckpoint{Version: binary.BigEndian.Uint64(row[:8]), Ack: binary.BigEndian.Uint64(row[8:16]), First: binary.BigEndian.Uint64(row[16:24]), Last: binary.BigEndian.Uint64(row[24:32])}
		copy(p.Digest[:], row[32:64])
		copy(p.Proof[:], row[64:96])
		if !p.valid() || (p.Version != 0 && int((p.Version-1)%2) != i) ||
			!bytes.Equal(row, senderSlot(p, id, cutoffMS, i)) {
			return z, false
		}
		slots[i] = p
	}
	previous, current := slots[0], slots[1]
	if previous.Version > current.Version {
		previous, current = current, previous
	}
	if current.Version == 0 {
		return z, true
	} // two exact, verified genesis slots above
	if !senderFollows(previous, current) {
		return z, false
	}
	return current, true
}

// Exclusive cooperating OS lock serializes readers, mark selection and writers, including
// fresh processes. A command linearizes at its authorized mark under that lock. Revocation
// before the mark wins; revocation after the mark cannot turn it into a new epoch's ACK.
// No success is returned until Sync; if Sync was ambiguous, readback must Sync again.
// Complete ambiguous reservations never authorize another submission.
func (s *senderJournal) update(ctx context.Context, next func(senderCheckpoint) (senderCheckpoint, bool)) (senderCheckpoint, bool) {
	var out senderCheckpoint
	if s == nil || s.root == nil || s.fence == nil || ctx == nil || ctx.Err() != nil || s.id == ([32]byte{}) {
		return out, false
	}
	// Refuse an already-lost writer before inspecting or syncing protected bytes.
	if !s.fence(ctx, func() bool { return ctx.Err() == nil }) {
		return out, false
	}
	ok := core.WithPrivateFleetSenderRecord(s.root, digestSenderID(s.id), func(f *os.File) bool {
		old, ok := loadSender(f, s.id, s.grant.expiresAt.UnixMilli())
		if !ok || f.Sync() != nil {
			return false
		}
		marks := 0
		valid := false
		accepted := s.fence(ctx, func() bool {
			marks++
			if marks != 1 || ctx.Err() != nil {
				return false
			}
			out = old
			if next != nil {
				out, ok = next(old)
				if !ok || out != old && !senderFollows(old, out) {
					return false
				}
			}
			valid = true
			return true
		})
		if !accepted || !valid || marks != 1 || ctx.Err() != nil {
			return false
		}
		if out == old {
			return true
		}
		position := int((out.Version - 1) % 2)
		buf := senderSlot(out, s.id, s.grant.expiresAt.UnixMilli(), position)
		if len(buf) != senderSlotLen {
			return false
		}
		off := int64(senderHeadLen + position*senderSlotLen)
		n, err := f.WriteAt(buf, off)
		return err == nil && n == len(buf) && f.Sync() == nil
	})
	if !ok {
		return senderCheckpoint{}, false
	}
	return out, true
}
func (s *senderJournal) read(ctx context.Context) (senderCheckpoint, bool) { return s.update(ctx, nil) }
func (s *senderJournal) start(ctx context.Context, fresh bool) (senderCheckpoint, bool) {
	return s.update(ctx, func(c senderCheckpoint) (senderCheckpoint, bool) {
		if fresh {
			return senderCheckpoint{Version: 1}, c.Version == 0
		}
		return c, c.Version != 0
	})
}
func (s *senderJournal) reserve(ctx context.Context, b localFleetRequest) (senderCheckpoint, bool) {
	if !b.valid() {
		return senderCheckpoint{}, false
	}
	dig, _ := hex.DecodeString(b.digest)
	return s.update(ctx, func(c senderCheckpoint) (senderCheckpoint, bool) {
		if c.Version == 0 || c.reserved() || b.first != c.Ack+1 {
			return c, false
		}
		p := senderCheckpoint{Version: c.Version + 1, Ack: c.Ack, First: b.first, Last: b.last}
		copy(p.Digest[:], dig)
		return p, true
	})
}
func (p senderCheckpoint) request() localFleetRequest {
	return localFleetRequest{p.First, p.Last, hex.EncodeToString(p.Digest[:])}
}

// An exact signed peer receipt and the locally captured reservation revision are both
// mandatory. Comparisons never derive an admitted range from the receipt itself.
func (s *senderJournal) settle(ctx context.Context, sp *spool, ticket senderCheckpoint, r receipt) bool {
	if s == nil || sp == nil || sp.grant != s.grant || sp.keyID != s.keyID || !sp.grant.live(sp.now()) || r.KeyID != sp.keyID || r.Binding != sp.binding || r.Epoch != sp.grant.scope.epoch || !validSignature(sp.key, r) ||
		!ticket.valid() || !ticket.reserved() || ticket.request() != (localFleetRequest{r.First, r.Last, r.Digest}) {
		return false
	}
	b, _ := json.Marshal(r)
	terminal := ticket
	terminal.Version++
	terminal.Proof = sha256.Sum256(b)
	terminal.Ack = r.Watermark
	_, ok := s.update(ctx, func(c senderCheckpoint) (senderCheckpoint, bool) { return terminal, c == ticket || c == terminal })
	return ok
}
