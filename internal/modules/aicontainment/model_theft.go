package aicontainment

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Thieves of cloud model keys first look whether their calls will be logged,
// or switch the logging off, and then run as many calls as the key allows.

var (
	loggingLooked  = regexp.MustCompile(`(?i)\b(get|describe)ModelInvocationLogging(Configuration)?\b|\bGetUseCaseForModelAccess\b|\bGetFoundationModelAvailability\b`)
	loggingStopped = regexp.MustCompile(`(?i)\b(delete|disable)ModelInvocationLogging(Configuration)?\b`)
	controlCall    = regexp.MustCompile(`(?i)(^|[:./])(Get|List|Describe|Put|Delete|Create|Update)[A-Z]`)
)

const (
	manyModelCalls = 100
	probeMemory    = 24 * time.Hour
)

type loggingProbe struct {
	at       time.Time
	address  string
	calls    int
	reported bool
}

func publicAddress(address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

func (c *Containment) checkKeyMisuse(event *core.SecurityEvent, user, endpoint string) {
	if user == "" {
		user = getStringDetail(event, "api_key_id")
	}
	call := endpoint + " " + getStringDetail(event, "action") + " " + getStringDetail(event, "operation")
	public := publicAddress(event.SourceIP)
	if loggingStopped.MatchString(call) && !strings.HasPrefix(getStringDetail(event, "status_code"), "4") {
		severity := core.SeverityMedium
		if public {
			severity = core.SeverityHigh
		}
		c.raiseAlert(event, severity,
			"Logging Of Model Calls Switched Off",
			fmt.Sprintf("%q switched off the record of model calls from %s. Thieves do this to use a key unseen. Switch the logging back on and check the key. MITRE ATT&CK T1685.002.", user, event.SourceIP),
			"model_logging_disabled")
		return
	}
	if user == "" || !public || !c.lookedThenCalled(event.SourceIP, core.AccountName(event, user), endpoint, call) {
		return
	}
	// A team's own batch job could look like this, so no address is blocked.
	observed := *event
	observed.ObservationOnly = true
	c.raiseAlert(&observed, core.SeverityHigh,
		"Model Key Looks Stolen",
		fmt.Sprintf("%q first asked from %s whether model calls are logged and then made %d model calls from there. Stolen keys are used this way, and the owner pays. Replace the key and set a spending limit now. MITRE ATT&CK T1078.004, T1496.", user, event.SourceIP, manyModelCalls),
		"model_key_abuse")
}

// lookedThenCalled counts the model calls from the address that asked about the
// logging. It is true once, when they become many.
func (c *Containment) lookedThenCalled(address, user, endpoint, call string) bool {
	c.keyUse.mu.Lock()
	defer c.keyUse.mu.Unlock()
	probe, ok := c.probes.Get(user)
	if ok && time.Since(probe.at) > probeMemory {
		ok = false
	}
	if loggingLooked.MatchString(call) {
		if !ok || probe.address != address {
			c.probes.Add(user, &loggingProbe{at: time.Now(), address: address})
		}
		return false
	}
	if !ok || probe.reported || probe.address != address || controlCall.MatchString(endpoint) {
		return false
	}
	probe.calls++
	probe.reported = probe.calls >= manyModelCalls
	return probe.reported
}
