package aiengine

import (
	"context"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// One enrolled account-view adapter, not a plan check or browser credential.
// The account owner must hold the short fence while calling mark exactly
// once with its independently verified current grant.
type dashboardAccountView struct {
	done           <-chan struct{}
	with           func(context.Context, statusReadGrant, func(statusReadGrant) bool) bool
	local, retired <-chan struct{}
}

func (v dashboardAccountView) alive() bool {
	return dashboardLive(v.done) && (v.local == nil || dashboardLive(v.local)) &&
		(v.retired == nil || dashboardLive(v.retired))
}

type engineDashboardStatus struct {
	projection *providerStatus
	account    dashboardAccountView
	engineDone <-chan struct{}
}

type engineDashboardView struct {
	status     statusViewLease
	account    dashboardAccountView
	engineDone <-chan struct{}
}

func dashboardLive(done <-chan struct{}) bool {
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

func (v engineDashboardView) active() bool {
	return v.status.active() && v.account.alive() && dashboardLive(v.engineDone)
}

// No registered production caller. actor is supplied by an already
// authenticated native owner, and neither its credential ref nor its local
// role can establish account membership. routes is the independent current
// engine configuration source, not a snapshot/body presented by the viewer.
func newEngineDashboardStatus(engine *core.Engine, actor core.OperatorInfo, grant statusReadGrant, expires time.Time,
	now func() time.Time, account dashboardAccountView, routes func() ([2]statusRoute, bool)) *engineDashboardStatus {
	if engine == nil || engine.Operators == nil || engine.Context() == nil || actor.ID != grant.operator ||
		actor.CredentialID == "" || account.with == nil || !account.alive() ||
		!dashboardLive(engine.Context().Done()) || routes == nil {
		return nil
	}
	registry := engine.Operators // pinned at trusted composition; no browser lookup
	engineDone := engine.Context().Done()
	if !registry.Authorize(actor, core.PermissionRead) {
		return nil
	}
	link := &engineDashboardStatus{account: account, engineDone: engineDone}
	link.projection = newProviderStatus(grant, expires, now,
		func(ctx context.Context, request statusReadGrant, project func([2]statusRoute) bool) bool {
			if !account.alive() || !dashboardLive(engineDone) {
				return false
			}
			calls, accomplished, scoped := 0, false, false
			// Registry -> protected account/parent -> projection is the
			// same order used at the writer checkpoint, without network I/O.
			err := registry.WithPermission(actor, core.PermissionRead, func(_ core.OperatorInfo) error {
				scoped = account.with(ctx, request, func(current statusReadGrant) bool {
					calls++
					if calls != 1 || current != request || ctx.Err() != nil || !account.alive() {
						return false
					}
					bindings, known := routes()
					accomplished = known && dashboardLive(engineDone) && project(bindings)
					return accomplished
				})
				return nil
			})
			if err == core.ErrOperatorPermission {
				link.projection.retire()
			}
			return err == nil && scoped && calls == 1 && accomplished && account.alive() && dashboardLive(engineDone)
		})
	if link.projection == nil {
		return nil
	}
	return link
}

// The receiver must clear a prior view if any of its loss signals closes or
// this exact recheck fails. This never transmits a cached detached envelope.
func (b *engineDashboardStatus) readView(ctx context.Context, version uint8, grant statusReadGrant, prior *engineDashboardView) (statusSnapshotV1, engineDashboardView, bool) {
	if b == nil || !b.account.alive() || !dashboardLive(b.engineDone) ||
		(prior != nil && (!prior.active() || prior.account.done != b.account.done || prior.account.local != b.account.local || prior.account.retired != b.account.retired || prior.engineDone != b.engineDone)) {
		return statusSnapshotV1{}, engineDashboardView{}, false
	}
	var previous *statusViewLease
	if prior != nil {
		previous = &prior.status
	}
	snap, lease, ok := b.projection.readView(ctx, version, grant, previous)
	view := engineDashboardView{lease, b.account, b.engineDone}
	if !ok || !view.active() {
		return statusSnapshotV1{}, engineDashboardView{}, false
	}
	return snap, view, true
}
