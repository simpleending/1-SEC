package aiengine

import "net/http"

// Neither a 403 nor a 429 identifies the state of the account credential.
// Return only bounded local reasons. Never copy provider text or retry here.
func advisoryHTTPReason(code int) string {
	switch code {
	case http.StatusOK:
		return ""
	case http.StatusUnauthorized:
		return "credential_rejected"
	case http.StatusPaymentRequired:
		return "provider_payment_required"
	case http.StatusForbidden:
		return "provider_access_denied"
	case http.StatusTooManyRequests:
		return "provider_limit_reported"
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout, 529:
		return "provider_temporarily_unavailable"
	default:
		return "provider_http_rejected"
	}
}
