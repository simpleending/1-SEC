package collect

import (
	"cmp"
	"encoding/json"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Findings of other tools keep the name and the level that the tool gave them.

// GuardDuty exports one finding in each line, and sends the same form through
// EventBridge. https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html
func isGuardDuty(raw record) bool {
	return raw.text("type") != "" && raw.text("schemaVersion") != "" && raw["severity"] != nil && raw.at("service") != nil && raw.at("resource").text("resourceType") != ""
}

func (c *JSONLogCollector) buildGuardDutyEvent(r record) *core.SecurityEvent {
	// https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html
	score, _ := r["severity"].(float64)
	severity := core.SeverityInfo
	switch {
	case score >= 9:
		severity = core.SeverityCritical
	case score >= 7:
		severity = core.SeverityHigh
	case score >= 4:
		severity = core.SeverityMedium
	case score >= 1:
		severity = core.SeverityLow
	}
	resource, service := r.at("resource"), r.at("service")
	place := resource.at("instanceDetails").text("instanceId")
	for _, name := range []string{"eksClusterDetails", "ecsClusterDetails", "lambdaDetails", "rdsDbInstanceDetails"} {
		place = cmp.Or(place, resource.at(name).text("name", "functionName", "dbInstanceIdentifier"))
	}
	buckets, _ := resource["s3BucketDetails"].([]any)
	if len(buckets) > 0 {
		bucket, _ := buckets[0].(map[string]any)
		place = cmp.Or(place, record(bucket).text("name"))
	}
	action := service.at("action")
	address := ""
	for _, name := range []string{"awsApiCallAction", "kubernetesApiCallAction", "networkConnectionAction", "rdsLoginAttemptAction"} {
		address = cmp.Or(address, action.at(name, "remoteIpDetails").text("ipAddressV4", "ipAddressV6"))
	}
	event := finding(severity, r.text("type"), r.text("severity"), "reported_by", "AWS GuardDuty",
		"finding_id", r.text("arn", "id"), "resource", cmp.Or(place, resource.text("resourceType")),
		"user", cmp.Or(resource.at("accessKeyDetails").text("userName"), resource.at("kubernetesDetails", "kubernetesUserDetails").text("username")),
		"account_id", r.text("accountId"), "region", r.text("region"), "description", r.text("title"))
	if r.text("severity") == "" {
		event.Details["vendor_level"] = formatNumber(score)
	}
	event.SourceIP = ipOnly(address)
	sample := strings.HasPrefix(r.text("title"), "[SAMPLE]") || service.at("additionalInfo")["sample"] == true
	var more record
	if text := service.at("additionalInfo").text("value"); json.Unmarshal([]byte(text), &more) == nil {
		sample = sample || more["sample"] == true
	}
	return asReport(event, service["archived"] == true, sample)
}

func formatNumber(n float64) string {
	text, _ := json.Marshal(n)
	return string(text)
}

// Security Hub collects the findings of many products in one form.
// https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format-syntax.html
func isSecurityHub(raw record) bool {
	return raw.text("ProductArn") != "" && raw.text("Title") != "" && raw.at("Severity") != nil
}

func (c *JSONLogCollector) buildSecurityHubEvent(r record) *core.SecurityEvent {
	level := r.at("Severity").text("Label")
	severity := severityWord(level)
	if level == "" { // older records hold only a number from 0 to 100
		score, _ := r.at("Severity")["Normalized"].(float64)
		level = formatNumber(score)
		switch {
		case score >= 90:
			severity = core.SeverityCritical
		case score >= 70:
			severity = core.SeverityHigh
		case score >= 40:
			severity = core.SeverityMedium
		case score >= 1:
			severity = core.SeverityLow
		}
	}
	product := cmp.Or(r.text("ProductName"), r.at("ProductFields").text("aws/securityhub/ProductName"))
	tool := "AWS Security Hub"
	if product != "" && product != "Security Hub" {
		tool = product + " through AWS Security Hub"
	}
	place := ""
	resources, _ := r["Resources"].([]any)
	if len(resources) > 0 {
		first, _ := resources[0].(map[string]any)
		place = record(first).text("Id")
	}
	id, compliance := r.text("Id"), r.at("Compliance").text("Status")
	if compliance != "" {
		// One setting can be wrong on hundreds of things. That is one job.
		id = r.text("GeneratorId") + " " + r.text("AwsAccountId")
	}
	event := finding(severity, r.text("Title"), level, "reported_by", tool, "finding_id", id, "resource", place,
		"account_id", r.text("AwsAccountId"), "region", r.text("Region"), "description", r.text("Description"))
	workflow := r.at("Workflow").text("Status")
	over := r.text("RecordState") == "ARCHIVED" || workflow == "SUPPRESSED" || workflow == "RESOLVED" || compliance == "PASSED" || compliance == "NOT_AVAILABLE"
	return asReport(event, over, r["Sample"] == true)
}

// asReport marks an event as the word of another tool. What that tool closed,
// and the samples it makes for a test, are kept but not shown as an alert.
func asReport(event *core.SecurityEvent, over, sample bool) *core.SecurityEvent {
	event.ObservationOnly = true
	event.Details["audit_record"] = true
	if over || sample {
		event.Severity = core.SeverityInfo
	}
	if sample {
		event.Details["sample"] = true
	}
	return event
}
