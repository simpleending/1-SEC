package cloudposture

import (
	"fmt"
	"strings"

	"github.com/1sec-project/1sec/internal/awsfindings"
	"github.com/1sec-project/1sec/internal/core"
)

// A resource finding is one exact fact about one resource, as sent by
// the AWS posture collector. The matching account snapshot arrives separately, so a
// finding adds no snapshot receipt and no count alert.
func isResourceFinding(event *core.SecurityEvent) bool {
	finding, _ := event.Details["resource_finding"].(bool)
	return finding
}

// sentSeparately is true for a snapshot whose findings have events of their own.
// Its counts stay the same scan after scan, so they raise nothing.
func sentSeparately(event *core.SecurityEvent) bool {
	separate, _ := event.Details["findings_sent_separately"].(bool)
	return separate && event.ObservationOnly
}

func (m *Manager) handleResourceFinding(event *core.SecurityEvent) {
	finding, known := awsfindings.Lookup(getStringDetail(event, "finding"))
	if !known {
		return
	}
	account, region := getStringDetail(event, "scope_id"), getStringDetail(event, "region")
	where := "AWS account " + core.PlainText(account, 32)
	if region != "global" && region != "" {
		where += ", region " + core.PlainText(region, 32)
	}
	description := fmt.Sprintf("%s in %s.", core.PlainText(getStringDetail(event, "resource"), 1500), where)
	if port := getStringDetail(event, "port"); port != "" {
		description += " Any address on the internet may connect to port " + strings.ReplaceAll(core.PlainText(port, 200), ",", ", ") + "."
	}
	if detail := getStringDetail(event, "detail"); detail != "" {
		detail = core.PlainText(detail, 300)
		description += " " + detail
		event = event.WithNames("resource", detail) // it can name a policy, a role or another account
	}
	description += " " + finding.Why

	place := awsfindings.Place{Account: account, Region: getStringDetail(event, "fix_region"), Name: getStringDetail(event, "fix_name"), Part: getStringDetail(event, "fix_part")}
	steps := []string{"Before you run anything: " + finding.Warning + " 1-SEC does not run these commands. Replace every word in capital letters."}
	if getIntDetail(event, "finding_count") > 1 {
		steps[0] += " The commands show the first resource; repeat them for the others."
	}
	m.raiseAlertWithSteps(event, min(event.Severity, core.ParseSeverity(finding.Highest)), finding.Title, description, finding.AlertType, append(steps, finding.Commands(place)...))
}
