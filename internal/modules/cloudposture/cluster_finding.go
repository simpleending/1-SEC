package cloudposture

import (
	"fmt"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
)

// handleClusterFinding makes one alert of what the repeated cluster check sent: the
// sum of the first look, or the new findings of one object.
func (m *Manager) handleClusterFinding(event *core.SecurityEvent) {
	where := "cluster " + core.PlainText(getStringDetail(event, "scope_id"), 200)
	resource := core.PlainText(getStringDetail(event, "resource"), 1500)
	severity := min(event.Severity, core.SeverityHigh)
	if first, _ := event.Details["first_look"].(bool); first {
		m.raiseAlertWithSteps(event, severity, "Risky Settings in the Cluster",
			fmt.Sprintf("The first look at the %s found %d settings with high and %d with medium severity. The first ones: %s. From now on only new ones raise an alert.",
				where, getIntDetail(event, "high_count"), getIntDetail(event, "medium_count"), resource),
			"cluster_first_look", []string{"See all of them with the reason and the fix: 1sec check --cluster --format html --output cluster.html",
				"Start with the high ones", "Accept what has to stay with collectors.accepted_findings"})
		return
	}
	var titles, whys, steps []string
	names := strings.Split(getStringDetail(event, "findings"), ",")
	for _, rule := range filecheck.Rules() {
		if slices.Contains(names, rule.ID) && strings.HasPrefix(rule.ID, "k8s-") {
			titles = append(titles, rule.Title+" ("+rule.ID+")")
			whys = append(whys, rule.Why)
			steps = append(steps, rule.Fix)
		}
	}
	if len(titles) == 0 {
		return
	}
	title := "New Risky Setting in the Cluster"
	if len(titles) > 1 {
		title = "New Risky Settings in the Cluster"
	}
	description := fmt.Sprintf("%s in the %s: %s.", resource, where, strings.Join(titles, "; "))
	if detail := getStringDetail(event, "detail"); detail != "" {
		description += " Found: " + strings.TrimRight(core.PlainText(detail, 500), ".") + "."
	}
	description += " " + strings.Join(whys[:min(len(whys), 3)], " ")
	m.raiseAlertWithSteps(event, severity, title, description, "cluster_setting",
		append(steps[:min(len(steps), 10)], "If it is on purpose, accept it with collectors.accepted_findings"))
}
