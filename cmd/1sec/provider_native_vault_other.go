//go:build !windows

package main

func newNativeProviderBroker(providerVaultScope, authorizeProviderVault) (*scopedProviderBroker, error) {
	return nil, errProviderUnapproved
}
