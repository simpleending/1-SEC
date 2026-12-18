package fleetoutbox

import (
	"context"
	"crypto/ed25519"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Local, account and engine lifetimes come from three separate trusted
// owners. A local role, hosted plan display, or heartbeat is not dual consent.
type engineFleetLifetimes struct {
	engine, local, account, retired <-chan struct{}
}

func fleetLive(done <-chan struct{}) bool {
	if done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

func (l engineFleetLifetimes) live() bool {
	return fleetLive(l.engine) && fleetLive(l.local) && fleetLive(l.account) && (l.retired == nil || fleetLive(l.retired))
}

// One installed sender and one ephemeral test journal. The mutex never
// encompasses callback bytes or a transport; this is not crash durability.
type engineFleetJournal struct {
	mu    sync.Mutex
	grant consent
	life  engineFleetLifetimes
	state journal
	guard func(func() bool) bool
}

func (j *engineFleetJournal) tryTx(c consent, now time.Time, apply func(*journal) bool) bool {
	if j.guard != nil {
		return j.guard(func() bool { return j.tryCurrent(c, now, apply) })
	}
	return j.tryCurrent(c, now, apply)
}

func (j *engineFleetJournal) tryCurrent(c consent, now time.Time, apply func(*journal) bool) bool {
	if c != j.grant || !c.live(now) || !j.life.live() || !j.mu.TryLock() {
		return false
	}
	defer j.mu.Unlock()
	if !j.life.live() {
		return false
	}
	next := j.state
	next.rows, next.seenRefs = slices.Clone(next.rows), slices.Clone(next.seenRefs)
	if !apply(&next) || !j.life.live() {
		return false
	}
	j.state = next
	return true
}

type stagedEngineAlert struct {
	at  time.Time
	row item
}

type engineFleetLink struct {
	checkpoint *fleetSenderCheckpoint
	spool      *spool
	life       engineFleetLifetimes
	registry   *core.OperatorRegistry
	actor      core.OperatorInfo
	intake     chan stagedEngineAlert
	unknown    atomic.Bool
	drainMu    sync.Mutex
}

// Absent outside deliberate isolated composition. Install at most once per
// new local engine. Neither startup, providers nor dashboard reads call it.
// The producer retains only the allowed projection, never a raw core.Alert.
func attachEngineFleet(engine *core.Engine, actor core.OperatorInfo, c consent, local, account <-chan struct{},
	refKey [32]byte, pinnedReceiver ed25519.PublicKey, now func() time.Time) *engineFleetLink {
	link := makeEngineFleet(engine, actor, c, local, account, nil, refKey, pinnedReceiver, now, nil)
	if link != nil {
		engine.Pipeline.AddHandler(link.observe)
	}
	return link
}

func makeEngineFleet(engine *core.Engine, actor core.OperatorInfo, c consent, local, account, retired <-chan struct{},
	refKey [32]byte, pinnedReceiver ed25519.PublicKey, now func() time.Time, guard func(func() bool) bool) *engineFleetLink {
	if engine == nil || engine.Context() == nil || engine.Operators == nil || engine.Pipeline == nil ||
		now == nil || actor.ID != c.scope.operator || actor.CredentialID == "" {
		return nil
	}
	life := engineFleetLifetimes{engine.Context().Done(), local, account, retired}
	if !life.live() || !c.live(now()) || !engine.Operators.Authorize(actor, core.PermissionEngine) {
		return nil
	}
	store := &engineFleetJournal{grant: c, life: life, guard: guard}
	s := newSpool(c, refKey, pinnedReceiver, store, now)
	if s == nil {
		return nil
	}
	return &engineFleetLink{spool: s, life: life, registry: engine.Operators, actor: actor, intake: make(chan stagedEngineAlert, spoolLimit)}
}

func (l *engineFleetLink) observe(a *core.Alert) {
	if !l.life.live() || (l.checkpoint != nil && l.checkpoint.recoveryOnly) {
		return
	}
	row, ok := l.spool.projectAlert(a)
	now := l.spool.now().UTC()
	if !ok || !l.spool.grant.live(now) || a.Timestamp.Before(l.spool.grant.enabledAt) ||
		a.Timestamp.After(now) || !now.Before(a.Timestamp.Add(retention)) {
		return
	}
	select {
	case l.intake <- stagedEngineAlert{a.Timestamp, row}:
	default:
		l.unknown.Store(true) // no sequence allocated; never invent a gap
	}
}

// Nothing below runs in the detector callback. The owner supplies an
// explicitly bounded private send path. The receiver must independently
// fence exact writer/epoch and durably commit before signing its receipt.
func (l *engineFleetLink) drain(ctx context.Context, send func(batch) (receipt, bool)) bool {
	if send == nil {
		return false
	}
	return l.drainAdmitted(ctx, func(b batch, begin func(context.Context) bool) (receipt, bool) {
		if !begin(ctx) {
			return receipt{}, false
		}
		return send(b)
	})
}

func (l *engineFleetLink) drainAdmitted(ctx context.Context, send func(batch, func(context.Context) bool) (receipt, bool)) bool {
	if l == nil || ctx == nil || ctx.Err() != nil || send == nil || (l.checkpoint != nil && l.checkpoint.recoveryOnly) || !l.currentWriter() || !l.drainMu.TryLock() {
		return false
	}
	defer l.drainMu.Unlock()
	for i := 0; i < spoolLimit; i++ {
		select {
		case a := <-l.intake:
			if l.spool.append(a.at, a.row) == offerUnavailable {
				l.unknown.Store(true)
			}
		default:
			i = spoolLimit
		}
	}
	candidate, ok := l.spool.prepareFrame(true)
	if !ok || ctx.Err() != nil {
		return false
	}
	var ticket senderCheckpoint
	return l.spool.deliverFenced(candidate, func(frame batch, admit fleetFrameAdmission) (receipt, bool) {
		if ctx.Err() != nil || !l.currentWriter() {
			return receipt{}, false
		}
		return send(frame, func(sendCtx context.Context) bool {
			if sendCtx == nil || sendCtx.Err() != nil || ctx.Err() != nil {
				return false
			}
			if l.checkpoint != nil {
				// Persist the conservative may-send reservation before handing bytes to transport.
				// A transient or revoked admission afterwards never permits a resend.
				var ok bool
				ticket, ok = l.checkpoint.journal.reserve(sendCtx, localFleetRequest{frame.first, frame.last, frame.digest})
				if !ok {
					return false
				}
			}
			var committed bool
			// Match the ACK lock order: local credential, then the bounded
			// journal/owner transaction. Signing and transport stay outside.
			err := l.registry.WithPermission(l.actor, core.PermissionEngine, func(_ core.OperatorInfo) error {
				committed = admit(func() bool {
					return sendCtx.Err() == nil && ctx.Err() == nil && l.life.live()
				})
				return nil
			})
			return err == nil && committed
		})
	}, func(r receipt) bool {
		if l.checkpoint != nil {
			return l.settleSenderReceipt(ctx, ticket, r)
		}
		return l.ackReceipt(ctx, r)
	})
}

func (l *engineFleetLink) currentWriter() bool {
	return l.life.live() && l.spool.grant.live(l.spool.now().UTC()) &&
		l.registry.Authorize(l.actor, core.PermissionEngine)
}

// The native credential is fenced across only the bounded in-memory
// checkpoint, not the transport or signer. An elapsed/rotated local actor
// cannot acknowledge an otherwise valid historical receiver signature.
func (l *engineFleetLink) ackReceipt(ctx context.Context, r receipt) bool {
	if l.checkpoint != nil {
		return false
	} // a durable sender must carry its locally read revision.
	return l.ackOrdinaryReceipt(ctx, r)
}

func (l *engineFleetLink) ackOrdinaryReceipt(ctx context.Context, r receipt) bool {
	var committed bool
	err := l.registry.WithPermission(l.actor, core.PermissionEngine, func(_ core.OperatorInfo) error {
		committed = ctx != nil && ctx.Err() == nil && l.life.live() && l.spool.accept(r)
		return nil
	})
	return err == nil && committed
}
