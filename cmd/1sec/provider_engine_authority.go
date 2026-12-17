package main

import (
	"context"
	"sync"

	"github.com/1sec-project/1sec/internal/core"
)

func bindEngineProviderKeyAuthority(grant *core.LocalProviderKeyAuthority) (providerVaultScope, authorizeProviderVault, error) {
	s, ok := grant.Scope()
	if !ok {
		return providerVaultScope{}, nil, errProviderUnapproved
	}
	scope := providerVaultScope{
		tenant: s.Tenant, instance: s.Instance, operator: s.Operator, tier: providerCredentialTier(s.Purpose),
	}
	if !validProviderScope(scope) {
		return providerVaultScope{}, nil, errProviderUnapproved
	}
	auth := func(ctx context.Context, requested providerVaultScope, id providerID, action providerCredentialAction) (providerAuthorityLease, error) {
		var op core.LocalProviderKeyAction
		switch action {
		case credentialInspect:
			op = core.LocalProviderKeyInspect
		case credentialAdd:
			op = core.LocalProviderKeyAdd
		case credentialReplace:
			op = core.LocalProviderKeyReplace
		case credentialRemove:
			op = core.LocalProviderKeyRemove
		default:
			return providerAuthorityLease{}, errProviderUnapproved
		}
		epoch, release, err := grant.Acquire(ctx, core.LocalProviderKeyScope{
			Tenant: requested.tenant, Instance: requested.instance, Operator: requested.operator,
			Purpose: string(requested.tier), Provider: string(id),
		}, op)
		if err != nil {
			return providerAuthorityLease{}, errProviderUnapproved
		}
		return providerAuthorityLease{epoch: epoch, release: release}, nil
	}
	return scope, auth, nil
}

var nativeProviderKeyDialog sync.Mutex

// Serialize the entire protected dialogue, including the transition between
// confirmation and masked input. Vault and registry locks are taken only for
// their separate local transactions, never held during the dialogue.
func withExclusiveProviderKeyDialog(run func() (providerCredentialStatus, error)) (providerCredentialStatus, error) {
	if !nativeProviderKeyDialog.TryLock() {
		return credentialUnknown, errProviderUnapproved
	}
	defer nativeProviderKeyDialog.Unlock()
	return run()
}
