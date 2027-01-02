package cloudposture

import (
	"fmt"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
)

// wholeParts gives the parts of a list that fit into the text of an alert. None is
// cut, so that each one can be found again and hidden from a cloud model.
func wholeParts(text string, limit int) []string {
	var parts []string
	for part := range strings.SplitSeq(text, "; ") {
		part = core.PlainText(part, 400)
		if limit -= len(part) + 2; limit < 0 {
			break
		}
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

// handleClusterFinding makes one alert of what the repeated cluster check sent: the
// sum of the first look, or the new findings of one object.
func (m *Manager) handleClusterFinding(event *core.SecurityEvent) {
	where := "cluster " + core.PlainText(getStringDetail(event, "scope_id"), 200)
	objects := wholeParts(getStringDetail(event, "resource"), 2000)
	resource := strings.Join(objects, "; ")
	details := wholeParts(getStringDetail(event, "detail"), 600)
	event = event.WithNames("resource", objects...)
	for _, one := range objects {
		object, _, _ := strings.Cut(one, " (k8s-")
		event = event.WithNames("resource", object)
	}
	// A detail can name an account, a computer, an image or a folder. So all of it counts as a name.
	event = event.WithNames("resource", details...)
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
	if len(details) > 0 {
		description += " Found: " + strings.Join(details, "; ") + "."
	}
	description += " " + strings.Join(whys[:min(len(whys), 3)], " ")
	m.raiseAlertWithSteps(event, severity, title, description, "cluster_setting",
		append(steps[:min(len(steps), 10)], "If it is on purpose, accept it with collectors.accepted_findings"))
}
