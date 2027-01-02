package core

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/awsfindings"
	"github.com/1sec-project/1sec/internal/filecheck"
)

// AcceptedFinding keeps one finding of the AWS or cluster check on purpose, for one
// resource and until one day. It stays visible as accepted.
type AcceptedFinding struct {
	Finding  string `yaml:"finding"`
	Resource string `yaml:"resource"` // exactly as the alert or the status names it
	Reason   string `yaml:"reason"`
	Until    string `yaml:"until"` // the last day, as 2027-06-30
}

const maxAcceptedFindings = 500

// Expired is true after the end of the last day in UTC, and for a date that
// cannot be read.
func (a AcceptedFinding) Expired(now time.Time) bool {
	day, err := time.Parse(time.DateOnly, a.Until)
	return err != nil || !now.Before(day.AddDate(0, 0, 1))
}

func (c CollectorsConfig) validateAccepted() error {
	if len(c.AcceptedFindings) == 0 {
		return nil
	}
	has := func(kind string) bool {
		return slices.ContainsFunc(c.Sources, func(s CollectorConfig) bool { return s.Type == kind })
	}
	if !has("aws_posture") && !has("cluster_posture") {
		return fmt.Errorf("collectors.accepted_findings needs a source of type aws_posture or cluster_posture")
	}
	if len(c.AcceptedFindings) > maxAcceptedFindings {
		return fmt.Errorf("collectors.accepted_findings has more than %d entries", maxAcceptedFindings)
	}
	seen := map[[2]string]bool{}
	for i, a := range c.AcceptedFindings {
		where := fmt.Sprintf("collectors.accepted_findings[%d]", i)
		_, known := awsfindings.Lookup(a.Finding)
		switch ofCluster := strings.HasPrefix(a.Finding, "k8s-") && slices.Contains(filecheck.IDs(), a.Finding); {
		case ofCluster && !has("cluster_posture"), known && !has("aws_posture"):
			return fmt.Errorf("%s.finding %q belongs to a source that is not in collectors.sources", where, a.Finding)
		case !known && !ofCluster:
			return fmt.Errorf("%s.finding %q is unknown; use a name of the cluster check, such as k8s-privileged, or one of %s", where, a.Finding, strings.Join(awsfindings.IDs(), ", "))
		}
		if a.Resource == "" || a.Resource != strings.TrimSpace(a.Resource) || len(a.Resource) > 2048 {
			return fmt.Errorf("%s.resource must name one resource exactly as the alert shows it", where)
		}
		if strings.ContainsAny(a.Resource, "*?") {
			return fmt.Errorf("%s.resource cannot be a pattern; name each resource", where)
		}
		if n := len([]rune(strings.TrimSpace(a.Reason))); n < 3 || n > 500 || strings.ContainsFunc(a.Reason, unicode.IsControl) {
			return fmt.Errorf("%s.reason must say in 3 to 500 characters why this is right", where)
		}
		if _, err := time.Parse(time.DateOnly, a.Until); err != nil {
			return fmt.Errorf("%s.until must be a day such as 2027-06-30", where)
		}
		key := [2]string{a.Finding, a.Resource}
		if seen[key] {
			return fmt.Errorf("%s repeats an earlier entry", where)
		}
		seen[key] = true
	}
	return nil
}
