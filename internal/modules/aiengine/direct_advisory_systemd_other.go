//go:build !linux

package aiengine

import "context"

func systemdDirectAdvisorySource(DirectAdvisoryPurpose, directAdvisoryProfile, bool) OpenRouterCredentialSource {
	return nil
}

func systemdDirectAdvisoryReserve(directAdvisoryRouteConfig) func(context.Context) bool {
	return nil
}
