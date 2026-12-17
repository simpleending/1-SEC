package aiengine

import (
	"context"
	"crypto/sha256"
)

// Supplied only by the future trusted installation, never a CLI/wire request.
// It binds independent provider/account evidence to one exact signed grant,
// local credential revision and revocable scoped authority. The digest must
// be provisioned from the reviewed canonical grant, not the submitted bytes.
// Neither the request's ZDR flag nor a provider receipt supplies these facts.
type openRouterRouteReview struct {
	scope                          OpenRouterPilotScope
	purpose                        openRouterPurpose
	grantID, keyRevision           string
	grantDigest                    [sha256.Size]byte
	verifiedRetention, verifiedCap bool
	lifetime                       context.Context
	// The provider review/key-epoch guard must be a short in-memory fence.
	// It must not reenter the operator registry, perform I/O, or call mark
	// later. A retired scope denies, and its lifetime cancels in-flight work.
	withCurrent func(context.Context, OpenRouterPilotKeyReference, func() bool) bool
}

func (r *openRouterRouteReview) ready() bool {
	if r == nil {
		return false
	}
	_, known := r.purpose.policy()
	return r.scope.valid() && known && directProviderHex(r.grantID, 64) &&
		directProviderHex(r.keyRevision, 32) && r.grantDigest != ([sha256.Size]byte{}) &&
		r.verifiedRetention && r.verifiedCap && r.lifetime != nil && r.lifetime.Err() == nil &&
		r.withCurrent != nil
}

func (r *openRouterRouteReview) matches(g openRouterPilotGrant, canonical []byte) bool {
	return r.ready() && r.scope == g.Scope && r.purpose == g.Approval.Purpose &&
		r.grantID == g.Approval.ID && r.grantDigest == sha256.Sum256(canonical)
}

// This unregistered host has two typed entry points on purpose. OpenRouter
// grants, key references, ledger and receipts never become direct inputs.
// One approved slot per direct provider is enough for this manual pilot.
type privateProviderRoutes struct {
	direct map[string]*directProviderRoute
	router *OpenRouterOperatorPilot
	review *openRouterRouteReview
}

// Resolve local from the same immutable startup settings as the engine. This
// is a mode boundary, not remote approval. Invalid or uninspected settings
// also prevent a manual egress host from being created.
func newPrivateProviderRoutes(enabled bool, local localAdvisoryCapability, scope OpenRouterPilotScope, router *OpenRouterOperatorPilot,
	review *openRouterRouteReview, direct ...*directProviderRoute) *privateProviderRoutes {
	if !enabled || local.state != localAdvisoryUnselected || !scope.valid() ||
		(router == nil) != (review == nil) || (router == nil && len(direct) == 0) {
		return nil
	}
	out := &privateProviderRoutes{direct: make(map[string]*directProviderRoute), router: router}
	if router != nil {
		if router.scope != scope || !review.ready() || review.scope != scope {
			return nil
		}
		reviewCopy := *review
		out.review = &reviewCopy
	}
	for _, candidate := range direct {
		if candidate == nil || candidate.used == nil {
			return nil
		}
		s := candidate.pin.Scope
		if s.Operator.TenantID != scope.TenantID || s.Operator.InstanceID != scope.InstanceID || s.Plan != scope.Plan ||
			s.Provider == "openrouter" || out.direct[s.Provider] != nil {
			return nil
		}
		out.direct[s.Provider] = candidate
	}
	return out
}

func (host *privateProviderRoutes) runDirect(ctx context.Context, provider, purpose string, actor directProviderOperator,
	payload, signature []byte) directProviderReceipt {
	if host == nil || host.direct[provider] == nil {
		return directProviderReceipt{false, "not_sent", "route_unavailable"}
	}
	return host.direct[provider].run(ctx, actor, provider, purpose, payload, signature)
}

func (host *privateProviderRoutes) runOpenRouter(ctx context.Context, provider string, purpose openRouterPurpose,
	localOperatorToken, grantID string) OpenRouterPilotReceipt {
	if host == nil || host.router == nil || provider != "openrouter" || !host.review.ready() ||
		host.review.purpose != purpose || host.review.grantID != grantID {
		return OpenRouterPilotReceipt{Disposition: "not_sent", Reason: "route_unavailable"}
	}
	return host.router.runLocalApproval(ctx, localOperatorToken, grantID, host.review)
}
