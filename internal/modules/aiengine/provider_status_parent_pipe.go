package aiengine

import (
	"context"
	"encoding/json"

	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

// The native installer owns b and its typed route/configuration/receipt
// source. The read-only pipe gets only this exact lease and projection;
// it can never read a slot, start a runtime, or submit an inference.
func newParentStatusPipeReader(b *engineDashboardStatus, grant statusReadGrant,
	lease dashboardauthority.Lease) dashboardauthority.PipeStatusReader {
	currentGrant, ok := parentStatusReadGrant(lease.Binding())
	if b == nil || b.projection == nil || !ok || currentGrant != grant || b.projection.grant != grant {
		return nil
	}
	return func(ctx context.Context, requested dashboardauthority.Lease) dashboardauthority.PipeStatusProjection {
		if requested != lease {
			return dashboardauthority.PipeStatusProjection{}
		}
		snapshot, installed, ok := b.readView(ctx, 1, grant, nil)
		if !ok {
			return dashboardauthority.PipeStatusProjection{}
		}
		body, err := json.Marshal(snapshot)
		if err != nil {
			return dashboardauthority.PipeStatusProjection{}
		}
		end := snapshot.GeneratedAt.Add(statusSnapshotAge)
		for _, row := range snapshot.Rows {
			if ev := row.Evidence; ev.Freshness == "fresh" && ev.LastObservedAt != nil {
				if expiry := ev.LastObservedAt.Add(statusEvidenceAge); expiry.Before(end) {
					end = expiry
				}
			}
			if row.Usage.WindowEnd != nil && row.Usage.WindowEnd.Before(end) {
				end = *row.Usage.WindowEnd
			}
		}
		return dashboardauthority.PipeStatusProjection{Body: body, ValidUntil: end, Current: func(ctx context.Context) bool {
			if !installed.active() {
				return false
			}
			_, live, ok := b.readView(ctx, 1, grant, nil)
			return ok && live.status.owner == installed.status.owner && live.status.done == installed.status.done && installed.active()
		}}
	}
}
