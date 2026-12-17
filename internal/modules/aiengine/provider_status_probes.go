package aiengine

import "context"

func (p statusPurpose) name() string {
	if p == statusTriage {
		return "triage"
	}
	return "deep_analysis"
}

func directStatusProbeModel(provider string) string {
	switch provider {
	case "openai":
		return openAISyntheticModel
	case "anthropic":
		return anthropicSyntheticModel
	case "gemini":
		return geminiDirectModel
	case "deepseek":
		return deepSeekDirectAlias
	default:
		return ""
	}
}

// Only explicit authorized operations at the current provider host can
// produce these probe observations; reading status has no path here. These
// private entrypoints themselves do not issue an authority or grant.
func (host *privateProviderRoutes) runDirectProbeWithStatus(ctx context.Context, s *providerStatus, purpose statusPurpose, route statusRoute,
	actor directProviderOperator, payload, signature []byte) directProviderReceipt {
	denied := directProviderReceipt{false, "not_sent", "route_unavailable"}
	if s == nil || ctx == nil || ctx.Err() != nil || !purpose.valid() || host == nil {
		return denied
	}
	selected := host.direct[route.provider]
	expectedModel := directStatusProbeModel(route.provider)
	if selected == nil || expectedModel == "" {
		return denied
	}
	pin := selected.pin.Scope
	installed := s.grant.scope
	if pin.Provider != route.provider || pin.Purpose != purpose.name() ||
		pin.Operator.TenantID != installed.tenant || pin.Operator.InstanceID != installed.instance ||
		pin.Operator != actor || pin.PolicyEpoch != route.routeRevision || pin.SlotRevision != route.keyRevision {
		return denied
	}
	a := s.begin(purpose, route, statusProbeOrigin)
	if a.owner == nil || a.model != expectedModel {
		return denied
	}
	r := host.runDirect(ctx, route.provider, purpose.name(), actor, payload, signature)
	s.recordProbe(a, r.AttemptStarted, r.Disposition, r.Reason)
	return r
}

func (host *privateProviderRoutes) runRouterProbeWithStatus(ctx context.Context, s *providerStatus, purpose statusPurpose, route statusRoute,
	localOperatorToken, grantID string) OpenRouterPilotReceipt {
	denied := OpenRouterPilotReceipt{Disposition: "not_sent", Reason: "route_unavailable"}
	if s == nil || ctx == nil || ctx.Err() != nil || !purpose.valid() || route.provider != "openrouter" ||
		host == nil || host.router == nil || host.review == nil {
		return denied
	}
	pin, review := host.router.scope, host.review
	installed := s.grant.scope
	wantPurpose := openRouterPurpose(purpose.name())
	policy, ok := wantPurpose.policy()
	if !ok || pin.TenantID != installed.tenant || pin.InstanceID != installed.instance ||
		pin.PolicyRevision != route.routeRevision || review.keyRevision != route.keyRevision ||
		review.purpose != wantPurpose || !review.ready() || review.grantID != grantID {
		return denied
	}
	a := s.begin(purpose, route, statusProbeOrigin)
	if a.owner == nil || a.model != policy.model {
		return denied
	}
	r := host.runOpenRouter(ctx, route.provider, wantPurpose, localOperatorToken, grantID)
	s.recordProbe(a, r.AttemptStarted, r.Disposition, r.Reason)
	return r
}
