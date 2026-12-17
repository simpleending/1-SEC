package aiengine

import (
	"context"
	"encoding/binary"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

// The protected parent hands over a named read-only lease, not a provider key
// or action capability. Reads can only consume current source-owned routes.
func newParentDashboardStatus(engine *core.Engine, actor core.OperatorInfo, lease dashboardauthority.Lease,
	routes func() ([2]statusRoute, bool)) (*engineDashboardStatus, statusReadGrant) {
	b := lease.Binding()
	g, ok := parentStatusReadGrant(b)
	if !ok || !lease.EngineMatches(engine) || !lease.ActorMatches(actor) {
		return nil, statusReadGrant{}
	}
	local, account, retired := lease.Losses()
	view := dashboardAccountView{
		done: account, local: local, retired: retired,
		with: func(ctx context.Context, request statusReadGrant, mark func(statusReadGrant) bool) bool {
			return request == g && lease.Guard(ctx, dashboardauthority.ProviderStatusRead, func() bool { return mark(g) })
		},
	}
	out := newEngineDashboardStatus(engine, actor, g, b.ExpiresAt, lease.Clock, view, routes)
	if out == nil {
		return nil, statusReadGrant{}
	}
	return out, g
}

func parentStatusReadGrant(b dashboardauthority.Binding) (statusReadGrant, bool) {
	if b.Permission != dashboardauthority.ProviderStatusRead {
		return statusReadGrant{}, false
	}
	var generation statusEpoch
	binary.BigEndian.PutUint64(generation[8:], b.Epoch)
	grant := statusReadGrant{
		scope:    statusInstall{tenant: b.Scope.Tenant, instance: b.Scope.Instance, epoch: statusEpoch(b.Scope.Incarnation)},
		operator: b.NamedOperator, id: statusEpoch(b.ID), epoch: generation, permission: statusReadPermission,
	}
	return grant, grant.valid()
}
