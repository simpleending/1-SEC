//go:build windows || linux || darwin

package aiengine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const fixtureOpenRouterKeyRevision = "ffffffffffffffffffffffffffffffff"

func providerRouteRouterReviewFixture(t *testing.T, f *localApprovalFixture) openRouterRouteReview {
	t.Helper()
	payload, _ := signSyntheticPilot(t, f.sign, f.grant)
	return openRouterRouteReview{
		scope: f.grant.Scope, purpose: f.grant.Approval.Purpose, grantID: f.grant.Approval.ID,
		keyRevision: fixtureOpenRouterKeyRevision, grantDigest: sha256.Sum256(payload),
		verifiedRetention: true, verifiedCap: true, lifetime: context.Background(),
		withCurrent: func(ctx context.Context, ref OpenRouterPilotKeyReference, mark func() bool) bool {
			return ctx.Err() == nil && ref.Scope == f.grant.Scope && ref.Purpose == "deep_analysis" &&
				ref.Reference == f.grant.Approval.SecretRef && ref.KeyRevision == fixtureOpenRouterKeyRevision && mark()
		},
	}
}

func TestPrivateProviderRoutesNeverReuseProofOrDoubleReserve(t *testing.T) {
	f := newLocalApprovalFixture(t)
	id := f.grant.Approval.ID
	stageLocalApproval(t, f.rootDir, id, f.frame(t, f.grant))
	ticket, budget := f.state(t)
	direct := directRouteHarness(t)
	scope := f.grant.Scope
	direct.approval.Pin.Scope.Operator.TenantID, direct.approval.Pin.Scope.Operator.InstanceID = scope.TenantID, scope.InstanceID
	direct.current = direct.approval.Pin.Scope
	review := providerRouteRouterReviewFixture(t, f)
	_, local, _ := inspectLocalAdvisory(map[string]any{})
	if newPrivateProviderRoutes(false, local, scope, f.p, &review, direct.newRoute()) != nil {
		t.Fatal("an unselected provider host was made active")
	}
	_, loopback, _ := inspectLocalAdvisory(exampleLocalSettings("http://127.0.0.1:18181"))
	if newPrivateProviderRoutes(true, loopback, scope, f.p, &review, direct.newRoute()) != nil {
		t.Fatal("a local mode created a manual router host despite its independent approval")
	}
	for _, unsupported := range []string{"missing review", "unverified cap", "unverified retention"} {
		copy := review
		ptr := &copy
		switch unsupported {
		case "missing review":
			ptr = nil
		case "unverified cap":
			copy.verifiedCap = false
		default:
			copy.verifiedRetention = false
		}
		if newPrivateProviderRoutes(true, local, scope, f.p, ptr, direct.newRoute()) != nil {
			t.Fatal("the caller's signed flags acted as independent router evidence")
		}
	}
	wrong := review
	wrong.grantDigest[0] ^= 1
	refused := newPrivateProviderRoutes(true, local, scope, f.p, &wrong)
	if got := refused.runOpenRouter(context.Background(), "openrouter", openRouterDeepAnalysisPurpose, f.token, id); got.AttemptStarted ||
		got.Reason != "signed_approval_unavailable" {
		t.Fatal("a valid signature alone replaced the separately pinned router approval")
	}
	noMark := review
	noMark.withCurrent = func(context.Context, OpenRouterPilotKeyReference, func() bool) bool { return true }
	unmarked := newPrivateProviderRoutes(true, local, scope, f.p, &noMark)
	if got := unmarked.runOpenRouter(context.Background(), "openrouter", openRouterDeepAnalysisPurpose, f.token, id); got.AttemptStarted ||
		got.Reason != "operator_authority_unavailable" {
		t.Fatal("an unmarked review claimed an authorized reservation")
	}
	routes := newPrivateProviderRoutes(true, local, scope, f.p, &review, direct.newRoute())
	if routes == nil {
		t.Fatal("independently scoped fictional host did not load")
	}
	if got := routes.runDirect(context.Background(), "openrouter", "deep_analysis", direct.current.Operator, nil, nil); got.Reason != "route_unavailable" {
		t.Fatal("the direct ledger was reachable for an OpenRouter selection")
	}
	for _, label := range []string{"deepseek", "OpenRouter", ""} {
		if got := routes.runOpenRouter(context.Background(), label, openRouterDeepAnalysisPurpose, f.token, id); got.Reason != "route_unavailable" {
			t.Fatal("an alternate provider could reach the real router pathway")
		}
	}
	if got := routes.runOpenRouter(context.Background(), "openrouter", openRouterTriagePurpose, f.token, id); got.Reason != "route_unavailable" {
		t.Fatal("the same signed grant was reachable via another router purpose")
	}
	if a, b := f.state(t); !bytes.Equal(a, ticket) || !bytes.Equal(b, budget) || len(direct.events) != 0 || f.lookups != 0 || f.sends != 0 {
		t.Fatal("a wrong proof or route mutated a ledger or accessed a provider")
	}
	if got := routes.runOpenRouter(context.Background(), "openrouter", openRouterDeepAnalysisPurpose, f.token, id); !got.AttemptStarted ||
		got.Disposition != "verified_synthetic_reply" || f.lookups != 1 || f.sends != 1 || len(direct.events) != 0 {
		t.Fatalf("the approved request was not isolated to the OpenRouter path: %+v", got)
	}
	_, frame := f.state(t)
	after, ok := decodeOpenRouterBudget(frame)
	if !ok || after.Deep.ReservedAttempts != 1 || after.Deep.ReservedMicros != f.grant.Approval.KeyCapMicros ||
		after.Triage.ReservedAttempts != 0 {
		t.Fatal("approval was not reserved exactly once in its provider-owned budget")
	}
	if got := routes.runOpenRouter(context.Background(), "openrouter", openRouterDeepAnalysisPurpose, f.token, id); got.AttemptStarted ||
		f.lookups != 1 || f.sends != 1 {
		t.Fatal("spent OpenRouter approval was reusable")
	}
}

func TestOpenRouterReviewFenceOrdersLocalAuthorityAndRetirement(t *testing.T) {
	for _, phase := range []string{"named revoke before entry", "rotate during protected read", "replace provider key during read", "retire review during read", "revoke after cutoff"} {
		t.Run(phase, func(t *testing.T) {
			f := newLocalApprovalFixture(t)
			otherAdmin, _, err := f.ops.Enroll(core.OperatorSpec{ID: "fixture-other-admin", Role: "administrator"}, f.actor)
			if err != nil {
				t.Fatal(err)
			}
			id := f.grant.Approval.ID
			stageLocalApproval(t, f.rootDir, id, f.frame(t, f.grant))
			review := providerRouteRouterReviewFixture(t, f)
			ctx, retire := context.WithCancel(context.Background())
			defer retire()
			review.lifetime = ctx
			activeRevision := fixtureOpenRouterKeyRevision
			check := review.withCurrent
			review.withCurrent = func(ctx context.Context, ref OpenRouterPilotKeyReference, mark func() bool) bool {
				return activeRevision == ref.KeyRevision && check(ctx, ref, mark)
			}
			_, local, _ := inspectLocalAdvisory(map[string]any{})
			routes := newPrivateProviderRoutes(true, local, f.grant.Scope, f.p, &review)
			if routes == nil {
				t.Fatal("ordered private fixture could not bind active review")
			}
			oldResolve := f.p.resolve
			f.p.resolve = func(ctx context.Context, ref OpenRouterPilotKeyReference) ([]byte, error) {
				if ref.KeyRevision != fixtureOpenRouterKeyRevision {
					t.Error("resolver did not receive the exact private provider revision")
				}
				key, err := oldResolve(ctx, ref)
				switch phase {
				case "rotate during protected read":
					if _, _, err := f.ops.Rotate(f.actor.ID, f.now.Add(time.Hour), f.actor); err != nil {
						t.Error("fixture could not rotate the named authority")
					}
				case "replace provider key during read":
					activeRevision = "cccccccccccccccccccccccccccccccc"
				case "retire review during read":
					retire()
				}
				return key, err
			}
			f.p.exchange.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				f.sends++
				if phase != "revoke after cutoff" {
					t.Error("pre-cutoff invalidation reached the exchange")
					return nil, errors.New("unexpected fixture dispatch")
				}
				// A same-registry revoke must finish while the one fake
				// exchange is outstanding: no operator lock crosses I/O.
				done := make(chan error, 1)
				go func() { done <- f.ops.Revoke(f.actor.ID, otherAdmin) }()
				select {
				case err := <-done:
					if err != nil {
						t.Error("fixture revoke failed after cutoff")
					}
				case <-req.Context().Done():
					t.Error("the final fence still held registry authority across dispatch")
				}
				retire()
				return nil, errors.New("fixture delivery unavailable")
			})
			if phase == "named revoke before entry" {
				if err := f.ops.Revoke(f.actor.ID, otherAdmin); err != nil {
					t.Fatal(err)
				}
			}
			out := routes.runOpenRouter(context.Background(), "openrouter", openRouterDeepAnalysisPurpose, f.token, id)
			if phase == "revoke after cutoff" {
				if out != (OpenRouterPilotReceipt{true, "indeterminate", "exchange_not_confirmed"}) || f.sends != 1 || f.lookups != 1 {
					t.Fatal("the uncertain after-cutoff dispatch was called unsent or retried")
				}
			} else if out.AttemptStarted || out.Disposition != "not_sent" || f.sends != 0 ||
				(phase == "named revoke before entry" && f.lookups != 0) ||
				(phase != "named revoke before entry" && f.lookups != 1) {
				t.Fatalf("invalidation did not constrain key or sender at %s: %+v", phase, out)
			}
		})
	}
}
