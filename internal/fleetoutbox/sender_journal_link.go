package fleetoutbox

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

type fleetSenderCheckpoint struct {
	journal      *senderJournal
	recoveryOnly bool
}

// senderProvisioningMaterial returns only a locator and fixed empty bytes for the
// protected provisioner. It grants no access; open and every operation still fence the
// independently authenticated native parent. The caller is responsible for CREATE_NEW,
// exact private root/ACL and durable directory custody; this helper never writes a file.
func senderProvisioningMaterial(pin dashboardauthority.WriterAuthorityPin, actor core.OperatorInfo, pins protectedFleetReceiver, cutoff time.Time) ([32]byte, []byte) {
	var zero [32]byte
	der, err := x509.MarshalPKIXPublicKey(pins.receiptKey)
	if err != nil || cutoff.IsZero() || cutoff.After(pins.expiresAt) || pin.Binding == "" || actor.CredentialID == "" {
		return zero, nil
	}
	rootDigest := sha256.Sum256(pins.rootDER)
	material, err := json.Marshal([]any{"1sec-fleet-sender-owner-v1", pin, actor.ID, actor.CredentialID, digestHex(der), hex.EncodeToString(pins.leafPin[:]), hex.EncodeToString(rootDigest[:]), pins.expiresAt.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return zero, nil
	}
	id := sha256.Sum256(material)
	return id, virginSenderBytes(id, cutoff.UnixMilli())
}

// This is opt-in, against an independently held current first-party parent. In
// recovery mode it never registers an alert observer, allocates sequence numbers or sends
// a batch, even after settling an old receipt. Lost later rows/dedup state stay unknown.
// The host must separately provision a protected local record, retain/revalidate the
// original writer and pin on restart, and nominate the FS/revocation custody contract.
// Ordinary startup does not manufacture an owner, root, token, key, or default path.
func newProtectedFleetClientWithSenderJournal(ctx context.Context, engine *core.Engine, actor core.OperatorInfo, parent *dashboardauthority.Parent, refKey [32]byte, pins protectedFleetReceiver, root *os.Root, recoveryOnly bool) *localFleetClient {
	if parent == nil || root == nil {
		return nil
	}
	lease := parent.Lease(dashboardauthority.FleetWrite)
	pin, ok := parent.CurrentOwnerWriterPin(ctx)
	if !ok {
		return nil
	}
	return makeProtectedFleetClient(ctx, engine, actor, lease, refKey, pins, !recoveryOnly, func(c *localFleetClient) bool {
		b := lease.Binding()
		if pin.Binding != c.link.spool.binding || pin.Epoch != b.Epoch || pin.WriterKeyID != c.writerID || pin.WriterKeyID == c.link.spool.keyID || pin.DescriptorKeyID == c.link.spool.keyID {
			return false
		}
		// Pin covers owner-session, original writer and registry/consent revision. Include
		// receiver TLS and receipt trust, its cutoff, and the original local credential.
		id, genesis := senderProvisioningMaterial(pin, actor, pins, b.ExpiresAt)
		if len(genesis) != senderFileLen {
			return false
		}
		j := &senderJournal{root: root, id: id, grant: c.link.spool.grant, keyID: c.link.spool.keyID, fence: func(ctx context.Context, mark func() bool) bool {
			return lease.WithNative(ctx, dashboardauthority.FleetWrite, func(current dashboardauthority.Binding) bool {
				return current == b && lease.Clock().Before(pins.expiresAt) && mark()
			})
		}}
		_, ok := j.start(ctx, !recoveryOnly)
		if ok {
			c.link.checkpoint = &fleetSenderCheckpoint{j, recoveryOnly}
		}
		return ok
	})
}

func (l *engineFleetLink) settleSenderReceipt(ctx context.Context, p senderCheckpoint, r receipt) bool {
	if l.checkpoint == nil || !l.checkpoint.journal.settle(ctx, l.spool, p, r) || ctx.Err() != nil || !l.currentWriter() {
		return false
	}
	if l.checkpoint.recoveryOnly {
		return true
	}
	return l.ackOrdinaryReceipt(ctx, r)
}

// After a complete but ambiguously reported local settlement, an unchanged live
// RAM spool may still await normal row cleanup. Redo it only for the exact proof.
func (l *engineFleetLink) durableLookup(ctx context.Context) (senderCheckpoint, bool, bool) {
	cp := l.checkpoint
	p, ok := cp.journal.read(ctx)
	if !ok {
		return senderCheckpoint{}, false, false
	}
	if p.reserved() {
		return p, true, true
	}
	if p.Proof == ([32]byte{}) || cp.recoveryOnly {
		return senderCheckpoint{}, false, true
	}
	var need bool
	ok = l.spool.transact(l.spool.now(), func(j *journal) bool {
		x := j.pending
		need = x.submissionAdmitted && x.first == p.First && x.last == p.Last && x.digest == p.request().digest
		return true
	})
	if !ok || !need {
		return senderCheckpoint{}, false, ok
	}
	p.Version--
	p.Proof = [32]byte{}
	p.Ack = p.First - 1
	return p, true, true
}
