package fleetoutbox

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

// Root, TLS SPKI and receipt verification key are separately pinned public
// material from the protected installer. This is not trust discovery.
type protectedFleetReceiver struct {
	rootDER    []byte
	leafPin    [sha256.Size]byte
	receiptKey ed25519.PublicKey
	expiresAt  time.Time // protected paired manifest cutoff
}

// This explicit local composition never starts transport or reads a key.
// Install a single sender only after protected named enrollment and every
// receiver pin have passed, not upon opening or controlling a dashboard view.
func newProtectedFleetClient(ctx context.Context, engine *core.Engine, actor core.OperatorInfo, lease dashboardauthority.Lease,
	refKey [32]byte, pins protectedFleetReceiver) *localFleetClient {
	return makeProtectedFleetClient(ctx, engine, actor, lease, refKey, pins, true, nil)
}

func makeProtectedFleetClient(ctx context.Context, engine *core.Engine, actor core.OperatorInfo, lease dashboardauthority.Lease,
	refKey [32]byte, pins protectedFleetReceiver, observe bool, configure func(*localFleetClient) bool) *localFleetClient {
	b := lease.Binding()
	if ctx == nil || ctx.Err() != nil || b.Permission != dashboardauthority.FleetWrite ||
		!lease.ActorMatches(actor) || !lease.EngineMatches(engine) || pins.expiresAt.IsZero() ||
		!lease.Clock().Before(pins.expiresAt) || b.ExpiresAt.After(pins.expiresAt) {
		return nil
	}
	der, id, ok := lease.PublicWriter(ctx)
	if !ok {
		return nil
	}
	key, err := x509.ParsePKIXPublicKey(der)
	public, typeOK := key.(ed25519.PublicKey)
	if err != nil || !typeOK {
		return nil
	}
	local, account, retired := lease.Losses()
	c := consent{scope: grantScope{tenant: b.Scope.Tenant, instance: b.Scope.Instance, grant: b.GrantHex(),
		operator: b.NamedOperator, permission: "fleet.alerts.write", epoch: b.Epoch},
		engine: true, account: true, enabledAt: b.EnabledAt, expiresAt: b.ExpiresAt}
	link := makeEngineFleet(engine, actor, c, local, account, retired, refKey, pins.receiptKey, lease.Clock,
		func(tx func() bool) bool {
			// The owner lock covers the bounded journal transition, not I/O.
			return lease.Guard(engine.Context(), dashboardauthority.FleetWrite, tx)
		})
	if link == nil || link.spool.binding != b.FleetBinding() {
		return nil
	}
	client := newLocalFleetClient(link, localFleetWriter{public: public, sign: lease.SignFleet}, pins.rootDER, pins.leafPin)
	if client == nil || client.writerID != id || (configure != nil && !configure(client)) || (observe && !lease.AttachWriter(ctx, func() { engine.Pipeline.AddHandler(link.observe) })) {
		return nil
	}
	return client
}
