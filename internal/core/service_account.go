package core

import "regexp"

var (
	// serviceName covers the usual ways to name an account for a program. A
	// "service desk" is people and does not match.
	serviceName = regexp.MustCompile(`(?i)^([\w.-]{1,64}\\)?(svc|srvacct|sa[-_]|service[-_.]?(account|acct|user)\b)|[-_.](svc|service[-_]?account)(@|$)|\.gserviceaccount\.com$`)
	serviceKind = regexp.MustCompile(`(?i)\b(service[ _-]?(account|principal)|serviceprincipal|serviceaccount|service|workload|non[ _-]?human|machine)\b`)
)

// ServiceAccount reports an account that belongs to a program: what the source
// says about it, or else its name.
func ServiceAccount(event *SecurityEvent, username string) bool {
	for _, key := range []string{"account_type", "identity_type", "user_type", "principal_type"} {
		if kind := DetailText(event, key); kind != "" {
			return serviceKind.MatchString(kind[:min(len(kind), 100)])
		}
	}
	return len(username) <= 256 && serviceName.MatchString(username)
}
