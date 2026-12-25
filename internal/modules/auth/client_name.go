package auth

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// clientNameLookups is how many names may be looked up at once. More sign-ins
// than that are not checked, so slow DNS never holds up detection.
const clientNameLookups = 8

// checkClientName looks up the name a visitor's address claims through reverse
// DNS. The owner of an address may set any name there, such as one an allow
// list trusts, so the name must lead back to the address (CVE-2026-1490).
// The hostname field is not that name: it is the machine that reported.
func (f *Fortress) checkClientName(event *core.SecurityEvent) {
	name := strings.TrimSuffix(getStringDetail(event, "client_hostname"), ".")
	address := net.ParseIP(event.SourceIP)
	if address == nil || net.ParseIP(name) != nil || !strings.Contains(name, ".") {
		return
	}
	places, parent := f.lookups, f.ctx // Start may replace them while a lookup runs
	select {
	case places <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-places }()
		ctx, cancel := context.WithTimeout(parent, 2*time.Second)
		defer cancel()
		// Many honest names lead nowhere, and DNS can be down.
		found, err := f.lookupHost(ctx, name)
		if err != nil || len(found) == 0 || slices.ContainsFunc(found, func(s string) bool { return address.Equal(net.ParseIP(s)) }) {
			return
		}
		f.raiseAlert(event, core.SeverityMedium,
			"Visitor Name Does Not Belong To Its Address",
			fmt.Sprintf("Sign-in from %s claims the name %q, but that name leads to other addresses. A forged name can pass an allow list of host names. Ref: CVE-2026-1490.",
				event.SourceIP, name),
			"ptr_spoofing")
	}()
}
