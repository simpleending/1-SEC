package aiengine

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestProviderStatusViewLeaseInvalidatesOnExactKeyOrRouteGeneration(t *testing.T) {
	h := providerStatusFixture(t)
	ctx := context.Background()
	tr := fixtureStatusRoute("openai", 2)
	deep := fixtureStatusRoute("gemini", 2)
	if !h.configure(statusTriage, statusConfig{tr, statusReady, openAISyntheticModel}) ||
		!h.configure(statusDeepAnalysis, statusConfig{deep, statusReady, geminiDirectModel}) {
		t.Fatal("synthetic routes did not become current")
	}
	start := h.now.Truncate(time.Hour)
	for purpose, route := range [2]statusRoute{tr, deep} {
		p := statusPurpose(purpose)
		attempt := h.status.begin(p, route, statusInferenceOrigin)
		if !h.status.recordInference(attempt, statusResult{code: statusSuccess}) ||
			!h.status.recordMeter(p, route, statusMeter{revision: 1, start: start, end: start.Add(time.Hour),
				requests: statusCounter{0, true}}) {
			t.Fatal("current synthetic observation or meter missing")
		}
	}
	old, lease, ok := h.status.readView(ctx, 1, h.grant, nil)
	if !ok || !lease.active() || old.Rows[0].Status != "connected" ||
		old.Rows[1].Status != "connected" || old.Rows[0].Usage.Requests == nil {
		t.Fatal("initial authorized view did not capture actual status")
	}
	//lint:ignore SA9005 The regression intentionally marshals the opaque authority and requires an empty object.
	if data, err := json.Marshal(lease); err != nil || string(data) != "{}" {
		t.Fatal("private view authority was serialized")
	}
	if same, _, ok := h.status.readView(ctx, 1, h.grant, &lease); !ok || same.Rows[0].Status != "connected" {
		t.Fatal("unchanged current authority could not recheck view")
	}

	pending := h.status.begin(statusTriage, tr, statusInferenceOrigin)
	next := tr
	next.generation++
	next.keyRevision = "11111111111111111111111111111111"
	h.current[statusTriage] = next
	if out, replacement, ok := h.status.readView(ctx, 1, h.grant, &lease); ok || out.SchemaVersion != 0 || replacement.active() {
		t.Fatal("an unnotified current key rotation still permitted handoff of an old view")
	}
	if !h.configure(statusTriage, statusConfig{next, statusReady, openAISyntheticModel}) || lease.active() {
		t.Fatal("accepted key rotation did not immediately revoke the old view channel")
	}
	select {
	case <-lease.done: // Receiver has an immediate clear signal, not a timer.
	default:
		t.Fatal("no trusted view invalidation notification")
	}
	if h.status.recordInference(pending, statusResult{code: statusSuccess}) {
		t.Fatal("retired key's pending result altered the current generation")
	}
	fresh, current, ok := h.status.readView(ctx, 1, h.grant, nil)
	if !ok || !current.active() || fresh.Rows[0].Status != "configured_untested" ||
		fresh.Rows[0].Evidence.LastOKAt != nil || fresh.Rows[0].Usage.Kind != "unknown" ||
		fresh.Rows[1].Status != "connected" || fresh.Rows[1].Usage.Requests == nil ||
		*fresh.Rows[1].Usage.Requests != 0 {
		t.Fatal("rotation did not clear only the changed purpose; the healthy control changed")
	}
	if h.configure(statusTriage, statusConfig{tr, statusReady, openAISyntheticModel}) || !current.active() {
		t.Fatal("a rejected late configuration invalidated a current view")
	}
	moved := deep
	moved.generation++
	moved.routeRevision = "99999999999999999999999999999999"
	if !h.configure(statusDeepAnalysis, statusConfig{moved, statusReady, geminiDirectModel}) || current.active() {
		t.Fatal("a route change on the separate purpose did not signal view replacement")
	}
}

func TestProviderStatusViewLeaseExactReadAuthorityExpiryAndRetirement(t *testing.T) {
	h := providerStatusFixture(t)
	ctx := context.Background()
	_, lease, ok := h.status.readView(ctx, 1, h.grant, nil)
	if !ok || !lease.active() {
		t.Fatal("fixture could not capture authorized view")
	}
	foreign := h.grant
	foreign.scope.instance = "different-install"
	if data, _, ok := h.status.readView(ctx, 1, foreign, &lease); ok || data.SchemaVersion != 0 {
		t.Fatal("a valid-looking foreign instance reused a cached view")
	}
	other := providerStatusFixture(t)
	if data, _, ok := other.status.readView(ctx, 1, other.grant, &lease); ok || data.SchemaVersion != 0 {
		t.Fatal("a second cache owner reused the first instance's view handle")
	}
	h.now = h.now.UTC().Truncate(time.Minute).Add(statusSnapshotAge)
	if data, _, ok := h.status.readView(ctx, 1, h.grant, &lease); ok || data.SchemaVersion != 0 {
		t.Fatal("cached view did not expire at its serialized minute boundary")
	}
	_, active, ok := h.status.readView(ctx, 1, h.grant, nil)
	if !ok || !active.active() {
		t.Fatal("expired view prevented still-authorized fresh capture")
	}
	h.live = false
	if data, _, ok := h.status.readView(ctx, 1, h.grant, &active); ok || data.SchemaVersion != 0 {
		t.Fatal("loss of named read authority handed off saved status")
	}
	// The trusted host must retire the named instance/grant when it receives
	// the real revocation or disconnect; the fixture invokes that local hook.
	h.status.retire()
	h.status.retire()
	if active.active() {
		t.Fatal("retirement did not synchronously clear old display leases")
	}
}

func TestProviderStatusViewLeaseDropsAReplyInvalidatedInsideHandoff(t *testing.T) {
	h := providerStatusFixture(t)
	h.status.authorize = func(_ context.Context, _ statusReadGrant, mark func([2]statusRoute) bool) bool {
		accepted := mark(h.current)
		r := fixtureStatusRoute("openai", 2)
		if !h.configure(statusTriage, statusConfig{r, statusReady, openAISyntheticModel}) {
			t.Fatal("fixture could not rotate after projection")
		}
		return accepted
	}
	out, lease, ok := h.status.readView(context.Background(), 1, h.grant, nil)
	if ok || out.SchemaVersion != 0 || lease.active() {
		t.Fatal("captured generation was handed off after it was invalidated")
	}
}
