package aiengine

import (
	"context"
	"encoding/json"
	"time"

	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

// nativeProviderStatusView separates one bounded snapshot from its generation
// fence. The generation can remain current after an individual snapshot
// expires; callers cannot disclose the snapshot after validUntil.
type nativeProviderStatusView struct {
	snapshot          statusSnapshotV1
	validUntil        time.Time
	generationCurrent func(context.Context) bool
}

// newNativeProviderStatusReader only reads the existing typed projection for
// the exact named parent lease. The installer must already own and independently
// maintain the active per-purpose routes. This adapter neither issues a lease
// nor gets credentials, starts providers, or performs a probe.
func newNativeProviderStatusReader(b *engineDashboardStatus, grant statusReadGrant,
	lease dashboardauthority.Lease) func(context.Context, dashboardauthority.Lease) (nativeProviderStatusView, bool) {
	binding := lease.Binding()
	currentGrant, ok := parentStatusReadGrant(binding)
	if b == nil || b.projection == nil || !ok || currentGrant != grant || b.projection.grant != grant {
		return nil
	}
	return func(ctx context.Context, requested dashboardauthority.Lease) (nativeProviderStatusView, bool) {
		if requested != lease {
			return nativeProviderStatusView{}, false
		}
		snapshot, installed, ok := b.readView(ctx, 1, grant, nil)
		if !ok {
			return nativeProviderStatusView{}, false
		}
		end := earlierStatusCutoff(installed.status.validUntil, binding.ExpiresAt)
		if !lease.Clock().Before(end) || !installed.active() {
			return nativeProviderStatusView{}, false
		}
		return nativeProviderStatusView{snapshot: snapshot, validUntil: end, generationCurrent: func(ctx context.Context) bool {
			if !installed.active() {
				return false
			}
			_, live, ok := b.readView(ctx, 1, grant, nil)
			return ok && live.status.owner == installed.status.owner && live.status.done == installed.status.done && installed.active()
		}}, true
	}
}

// Existing read-pipe encoder; no transport, phase or JSON schema changes.
func newParentStatusPipeReader(b *engineDashboardStatus, grant statusReadGrant,
	lease dashboardauthority.Lease) dashboardauthority.PipeStatusReader {
	read := newNativeProviderStatusReader(b, grant, lease)
	if read == nil {
		return nil
	}
	return func(ctx context.Context, requested dashboardauthority.Lease) dashboardauthority.PipeStatusProjection {
		view, ok := read(ctx, requested)
		if !ok {
			return dashboardauthority.PipeStatusProjection{}
		}
		body, err := json.Marshal(view.snapshot)
		if err != nil {
			return dashboardauthority.PipeStatusProjection{}
		}
		return dashboardauthority.PipeStatusProjection{Body: body, ValidUntil: view.validUntil, Current: view.generationCurrent}
	}
}
