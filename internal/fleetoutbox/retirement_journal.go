package fleetoutbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	retirementJournalHeader       = "1SEC-FLEET-RETIRE-V2\n"
	retirementJournalPendingSize  = len(retirementJournalHeader) + sha256.Size
	retirementJournalTerminalSize = retirementJournalPendingSize + 1 + 2*sha256.Size
)

type retirementJournalPhase uint8

const (
	retirementJournalUnknown retirementJournalPhase = iota
	retirementJournalPending
	retirementJournalConfirmed
)

type retirementStoredProof struct {
	phase     retirementJournalPhase
	ackDigest [sha256.Size]byte
}

type retirementJournalIntent struct {
	target                  retirementTarget
	offeredUTC, deadlineUTC string
}

func retirementIntentFor(p *pendingRetirement) retirementJournalIntent {
	if p == nil || p.state == nil {
		return retirementJournalIntent{}
	}
	s := p.state
	return retirementJournalIntent{s.target, s.offered.UTC().Format(time.RFC3339Nano), s.deadline.UTC().Format(time.RFC3339Nano)}
}

func (r retirementJournalIntent) valid() bool {
	s := r.target
	if !validLocalFleetDigest(s.binding) || !validLocalFleetDigest(s.authority) || !validLocalFleetDigest(s.requestID) ||
		!validLocalFleetDigest(s.receiverKeyID) || s.receiverTrustGeneration == ([16]byte{}) || s.writerPinCommitment == ([sha256.Size]byte{}) ||
		s.epoch < 1 || s.epoch > maxSequence || s.watermark > maxSequence || s.receiverTrustExpiresMS <= 0 ||
		len(r.offeredUTC) > 35 || len(r.deadlineUTC) > 35 {
		return false
	}
	offered, offerErr := time.Parse(time.RFC3339Nano, r.offeredUTC)
	deadline, dueErr := time.Parse(time.RFC3339Nano, r.deadlineUTC)
	return offerErr == nil && dueErr == nil && offered.UTC().Format(time.RFC3339Nano) == r.offeredUTC &&
		deadline.UTC().Format(time.RFC3339Nano) == r.deadlineUTC && offered.Before(deadline) &&
		!deadline.After(offered.Add(retirementAckWindow)) && !deadline.After(time.UnixMilli(s.receiverTrustExpiresMS))
}

// A separately authorized local provisioner must reserve the exact request
// name once, with CREATE_NEW, persistent directory custody and file Sync.
// This code never provisions or repairs a file at verification/recovery time.
func retirementPendingBytes(r retirementJournalIntent) []byte {
	if !r.valid() {
		return nil
	}
	t := r.target
	meta, _ := json.Marshal([]any{"1sec-retirement-journal-v2", t.binding, t.authority, t.epoch, t.requestID, t.watermark,
		t.receiverKeyID, hex.EncodeToString(t.receiverTrustGeneration[:]), t.receiverTrustExpiresMS, hex.EncodeToString(t.writerPinCommitment[:]), r.offeredUTC, r.deadlineUTC})
	sum := sha256.Sum256(meta)
	return append([]byte(retirementJournalHeader), sum[:]...)
}

func retirementTerminalSuffix(pending []byte, receipt [sha256.Size]byte) []byte {
	data := append([]byte{'C'}, receipt[:]...)
	chained := sha256.Sum256(append(bytes.Clone(pending), data...))
	return append(data, chained[:]...)
}

func loadRetirementRecord(file *os.File, pending []byte) retirementStoredProof {
	var evidence [sha256.Size]byte
	info, err := file.Stat()
	if err != nil || len(pending) != retirementJournalPendingSize ||
		info.Size() != int64(retirementJournalPendingSize) && info.Size() != int64(retirementJournalTerminalSize) {
		return retirementStoredProof{}
	}
	var data [retirementJournalTerminalSize]byte
	buf := data[:int(info.Size())]
	if n, err := file.ReadAt(buf, 0); err != nil || n != len(buf) || !bytes.Equal(buf[:len(pending)], pending) {
		return retirementStoredProof{}
	}
	if len(buf) == len(pending) {
		return retirementStoredProof{phase: retirementJournalPending}
	}
	suffix := buf[len(pending):]
	copy(evidence[:], suffix[1:1+sha256.Size])
	if evidence == ([sha256.Size]byte{}) || !bytes.Equal(suffix, retirementTerminalSuffix(pending, evidence)) {
		return retirementStoredProof{}
	}
	return retirementStoredProof{phase: retirementJournalConfirmed, ackDigest: evidence}
}

// Trusted protected native owner/access fence. Use the independently stored
// current intent (including originally recorded time bounds and receiver
// trust), not wanted input. Run the marker exactly once, synchronously, under
// the grant/trust gate. Non-reentrant and no remote I/O. The fixed lock order
// is verifier -> local journal file -> local owner/trust fence. No actual
// production owner/issuer or root provisioning is installed here.
type retirementJournalAuthority func(context.Context, retirementJournalIntent, func(retirementJournalIntent) bool) bool

type retirementJournal struct{ root *os.Root }

// The optional protected-parent proof wraps only the short verifier mark,
// not disk I/O. The independent retirement/trust fence still owns the append.
func (j retirementJournal) verifyAtLocalMark(ctx context.Context, p *pendingRetirement, raw []byte,
	current retirementJournalAuthority, locally func(func() bool) bool) (confirmedRetirement, bool) {
	if ctx == nil || current == nil || locally == nil || len(raw) == 0 || len(raw) > retirementAckMaxBytes {
		return confirmedRetirement{}, false
	}
	intent := retirementIntentFor(p)
	pending := retirementPendingBytes(intent)
	if len(pending) == 0 {
		return confirmedRetirement{}, false
	}
	wire := bytes.Clone(raw)
	decoded, ok := decodeRetirementReceipt(wire)
	if !ok {
		return confirmedRetirement{}, false
	}
	// Different object order/whitespace must not give the same authenticated
	// receipt two historical identities. Include the exact signature.
	canonical, err := json.Marshal(decoded)
	if err != nil {
		return confirmedRetirement{}, false
	}
	proof := sha256.Sum256(canonical)
	fence := func(ctx context.Context, want retirementTarget, mark func(retirementTarget) bool) bool {
		if intent.target != want || ctx.Err() != nil || proof == ([sha256.Size]byte{}) {
			return false
		}
		return core.WithPrivateFleetRetirementRecord(j.root, want.requestID, func(file *os.File) bool {
			return j.current(ctx, intent, current, func() bool {
				if loadRetirementRecord(file, pending).phase != retirementJournalPending {
					return false
				}
				calls, marked := 0, false
				qualified := locally(func() bool {
					calls++
					if calls != 1 {
						return false
					}
					marked = mark(intent.target)
					return marked
				})
				if !qualified || calls != 1 || !marked {
					return false
				}
				terminal := retirementTerminalSuffix(pending, proof)
				n, err := file.WriteAt(terminal, int64(len(pending))) // Append only; never reset a partial state.
				return err == nil && n == len(terminal) && file.Sync() == nil
			})
		})
	}
	return p.verify(ctx, wire, fence)
}

// Read original authorized pending metadata or terminal native ACK digest only.
// An absent/corrupt/partial record remains unknown; no independent authority
// means no read. A historical terminal proof is not another confirmation.
func (j retirementJournal) read(ctx context.Context, intent retirementJournalIntent, authority retirementJournalAuthority) retirementStoredProof {
	pending := retirementPendingBytes(intent)
	if ctx == nil || ctx.Err() != nil || authority == nil || len(pending) == 0 {
		return retirementStoredProof{}
	}
	var out retirementStoredProof
	ok := core.WithPrivateFleetRetirementRecord(j.root, intent.target.requestID, func(file *os.File) bool {
		return j.current(ctx, intent, authority, func() bool {
			out = loadRetirementRecord(file, pending)
			// Recover a complete append only after confirming it on local storage.
			return out.phase != retirementJournalUnknown && (out.phase != retirementJournalConfirmed || file.Sync() == nil)
		})
	})
	if !ok {
		return retirementStoredProof{}
	}
	return out
}

func (j retirementJournal) current(ctx context.Context, want retirementJournalIntent, owner retirementJournalAuthority, apply func() bool) bool {
	calls, done := 0, false
	ok := owner(ctx, want, func(current retirementJournalIntent) bool {
		calls++
		if calls != 1 || ctx.Err() != nil || current != want {
			return false
		}
		done = apply()
		return done
	})
	return ok && calls == 1 && done
}
