//go:build !linux

package aiengine

// Ordinary non-Linux startup acquires no provider secret. An authorized host
// may inject the established purpose-bound source through the constructor.
func systemdOpenRouterCredentialSource() OpenRouterCredentialSource {
	return nil
}

func systemdOpenRouterCatalogCredentialSource() OpenRouterCredentialSource {
	return nil
}

func systemdOpenRouterPurposeCredentialSource(DirectAdvisoryPurpose, bool) OpenRouterCredentialSource {
	return nil
}
