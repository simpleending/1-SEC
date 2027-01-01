package aiengine

type openRouterSystemdPurpose uint8

const (
	openRouterSystemdAdvisory openRouterSystemdPurpose = iota + 1
	openRouterSystemdCatalog
	openRouterSystemdRoot    = "/run/credentials/"
	openRouterSystemdKeyName = "openrouter-advisory"
)

// Use only fixed names; neither purpose obtains its path from the environment.
func openRouterSystemdScope(dir string, uid uint32, purpose openRouterSystemdPurpose) string {
	if uid == 0 {
		return ""
	}
	var name string
	switch purpose {
	case openRouterSystemdAdvisory:
		name = "1sec.service"
	case openRouterSystemdCatalog:
		name = "1sec-openrouter-settings.service"
	default:
		return ""
	}
	if dir != openRouterSystemdRoot+name {
		return ""
	}
	return name
}

// These transport names are scoped to exactly one reviewed analysis purpose.
// The settings/advisory unit boundary is independent of the credential name.
func openRouterPurposeCredentialName(purpose DirectAdvisoryPurpose) string {
	switch purpose {
	case DirectAdvisoryTriage:
		return "openrouter-triage"
	case exposurePurpose:
		return "openrouter-exposure-explain"
	case DirectAdvisoryDeep:
		return "openrouter-deep-analysis"
	case messageReviewPurpose:
		return "openrouter-message-review"
	case alertExplainPurpose:
		return "openrouter-alert-explain"
	default:
		return ""
	}
}
