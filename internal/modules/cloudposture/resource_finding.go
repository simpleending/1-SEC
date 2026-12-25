package cloudposture

import (
	"fmt"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// A resource finding is one exact fact about one resource, as sent by
// the AWS posture collector. The matching account snapshot arrives separately, so a
// finding adds no snapshot receipt and no count alert.
func isResourceFinding(event *core.SecurityEvent) bool {
	finding, _ := event.Details["resource_finding"].(bool)
	return finding
}

func (m *Manager) handleResourceFinding(event *core.SecurityEvent) {
	resource := truncate(getStringDetail(event, "resource"), 200)
	where := fmt.Sprintf("AWS account %s, region %s", truncate(getStringDetail(event, "scope_id"), 32), truncate(getStringDetail(event, "region"), 32))
	switch getStringDetail(event, "finding") {
	case "open_ingress":
		m.raiseAlert(event, core.SeverityCritical,
			"Security Group Open to Internet",
			fmt.Sprintf("Security group %s (%s) allows inbound traffic from any address to sensitive port %s. "+
				"Whether a running resource uses this group was not checked.",
				resource, where, truncate(getStringDetail(event, "port"), 64)),
			"open_security_group")
	case "public_access_block_incomplete":
		m.raiseAlert(event, core.SeverityMedium,
			"Bucket Public Access Block Not Fully On",
			fmt.Sprintf("Bucket %s (%s) does not have all four public access block settings on. "+
				"This does not show that the bucket is public: an account-wide block and the bucket policy were not checked.",
				resource, where),
			"bucket_public_access_block")
	case "root_without_mfa":
		m.raiseAlert(event, core.SeverityCritical,
			"AWS Root User Without MFA",
			fmt.Sprintf("The root user of %s has no multi-factor authentication.", strings.TrimSuffix(where, ", region global")),
			"aws_root_without_mfa")
	case "root_access_key":
		m.raiseAlert(event, core.SeverityHigh,
			"AWS Root User Has an Access Key",
			fmt.Sprintf("The root user of %s has a long-lived access key.", strings.TrimSuffix(where, ", region global")),
			"aws_root_access_key")
	case "no_trail":
		m.raiseAlert(event, core.SeverityHigh,
			"No CloudTrail Trail Covers a Region",
			fmt.Sprintf("No CloudTrail trail was listed for %s, so API activity there may leave no lasting record.", where),
			"aws_no_trail")
	}
}
