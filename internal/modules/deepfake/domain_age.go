package deepfake

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/maildomain"
)

// domainAges is *maildomain.Ages, and something else only in tests.
type domainAges interface {
	Registered(ctx context.Context, host string) (string, time.Time, error)
	Stats() maildomain.AgeStats
}

const (
	usualNewDays = 30
	ageWait      = 3 * time.Second // for all names of one message
	agedLinks    = 3
)

func readDomainAge(block map[string]any) (newDays int, err error) {
	raw, set := block["domain_age"]
	if !set {
		return 0, nil
	}
	settings, ok := raw.(map[string]any)
	on, isBool := settings["enabled"].(bool)
	if !ok || !isBool {
		return 0, errors.New("mail.domain_age must be a settings block with enabled: true or false")
	}
	for name := range settings {
		if name != "enabled" && name != "new_days" {
			return 0, fmt.Errorf("mail.domain_age.%s is unknown; the block takes enabled and new_days", core.PlainText(name, 60))
		}
	}
	newDays = usualNewDays
	if value, set := settings["new_days"]; set {
		if newDays, ok = value.(int); !ok || newDays < 1 || newDays > 365 {
			return 0, errors.New("mail.domain_age.new_days must be a whole number from 1 to 365")
		}
	}
	if !on {
		return 0, nil
	}
	return newDays, nil
}

// These findings name a young domain. True: that makes them more serious by one
// step. A young domain without such a finding is no alert, since every honest
// company starts with one.
var worseWhenNew = map[string]bool{
	"payment_redirect": true, "help_desk_scam": true, "callback_scam": true, "credential_lure": true, "gift_card_request": true,
	"brand_in_domain": true, "look_alike_link": true, "ai_phishing": false, "domain_spoof": false, "colleague_name": false, "disguised_attachment": false,
}

// domainAge asks for the age of the sender's domain and of the first links, and
// only for a message that another rule found. An unknown age changes nothing.
func (s *Shield) domainAge(event *core.SecurityEvent, severity core.Severity, description, alertType string) (core.Severity, string) {
	worse, named := worseWhenNew[alertType]
	if s.ages == nil || !named || severity < core.SeverityMedium {
		return severity, description
	}
	ctx, cancel := context.WithTimeout(s.ctx, ageWait)
	defer cancel()
	for _, host := range s.hostsToAge(event) {
		name, at, err := s.ages.Registered(ctx, host)
		age := time.Since(at)
		if err != nil || age >= time.Duration(s.mail.newDays)*24*time.Hour {
			continue
		}
		if worse && severity == core.SeverityMedium {
			severity = core.SeverityHigh
		}
		return severity, description + fmt.Sprintf(" The domain %q is new: it was registered on %s.", name, at.Format(time.DateOnly))
	}
	return severity, description
}

// hostsToAge leaves out every name that the reader knows, so that the registry
// learns as little as possible.
func (s *Shield) hostsToAge(event *core.SecurityEvent) []string {
	known := s.knownDomains(event)
	strange := func(host string) bool {
		return host != "" && !isFreeMail(host) && !s.domainCheck.trusts(host) && !slices.ContainsFunc(known, func(k string) bool { return sameSite(host, k) })
	}
	var hosts []string
	// The address of a forged sender belongs to somebody else.
	if from := messageOrigin(event); !from.inside && !from.forged && strange(from.domain) {
		hosts = append(hosts, from.domain)
	}
	links := []string{getStringDetail(event, "link_host")}
	body, _ := core.ScanText(getStringDetail(event, "body"), core.ShortText)
	most := len(hosts) + agedLinks
	for _, host := range append(links, linkHosts(codeLinks(event)+"\n"+body)...) {
		if len(hosts) < most && strange(host) && !slices.ContainsFunc(hosts, func(h string) bool { return sameSite(h, host) }) {
			hosts = append(hosts, host)
		}
	}
	return hosts
}
