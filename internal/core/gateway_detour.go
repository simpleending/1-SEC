package core

import (
	"net/url"
	"regexp"
)

var gatewayDetour = regexp.MustCompile(`(?i)/\.\./+vpns/`)

// GatewayDetourText tells what somebody wants who climbs out of the public
// folder of a Citrix or NetScaler gateway.
const GatewayDetourText = "It climbs out of the public folder of a Citrix or NetScaler gateway to scripts that need no sign-in (CVE-2019-19781). Update the gateway, and look for scheduled tasks and new .xml and .pl files on it."

// GatewayDetour says whether an address does that, also when it is encoded twice.
func GatewayDetour(address string) bool {
	for range 3 {
		if gatewayDetour.MatchString(address) {
			return true
		}
		plain, err := url.PathUnescape(address)
		if err != nil || plain == address {
			return false
		}
		address = plain
	}
	return false
}
