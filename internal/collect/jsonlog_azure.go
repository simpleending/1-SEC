package collect

import (
	"cmp"
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The Azure Activity Log. Storage accounts and Event Hubs get one form, the
// portal, REST API and command line another. Both are on
// https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema

func isAzure(raw record) bool {
	if azureWord(raw, "operationName") == "" || raw.text("time", "eventTimestamp") == "" {
		return false
	}
	return raw["category"] != nil && (raw["resourceId"] != nil || raw["tenantId"] != nil) || raw.text("subscriptionId") != ""
}

// azureWord reads a field that is text in one form and {"value":...} in the other.
func azureWord(raw record, name string) string {
	return cmp.Or(raw.text(name), raw.at(name).text("value"))
}

// azureOpenings are changes that can let everybody in. Whether they do stands
// only in the request.
var azureOpenings = map[string]bool{
	"microsoft.network/networksecuritygroups/securityrules/write":     true,
	"microsoft.network/networksecuritygroups/write":                   true,
	"microsoft.storage/storageaccounts/blobservices/containers/write": true,
}

const claimNames = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/"

func (c *JSONLogCollector) buildAzureEvent(r record) *core.SecurityEvent {
	category := azureWord(r, "category")
	switch strings.ToLower(category) {
	case "signinlogs", "noninteractiveusersigninlogs", "auditlogs":
		return c.buildEntraEvent(r)
	case "security":
		if event := c.buildDefenderAlert(r); event != nil {
			return event
		}
	}
	operation := azureWord(r, "operationName")
	lower := strings.ToLower(operation)
	event := core.NewSecurityEvent(c.tag, "config_change", core.SeverityInfo, cutTo(operation, 500))
	set := func(name, value string) {
		if value != "" {
			event.Details[name] = value
		}
	}
	event.Details["audit_record"] = true
	set("provider", "azure")
	identity, rights := r.at("identity"), r.at("authorization")
	claims := identity.at("claims")
	if claims == nil {
		claims = r.at("claims")
	}
	if rights == nil {
		rights = identity.at("authorization")
	}
	set("user", cmp.Or(r.text("caller"), claims.text(claimNames+"upn", claimNames+"name", claimNames+"emailaddress", "name", "appid"), rights.at("evidence").text("principalId")))
	set("resource", r.text("resourceId"))
	set("region", r.text("location"))
	service, _, _ := strings.Cut(lower, "/")
	set("service", service)
	set("correlation_id", r.text("correlationId"))
	event.SourceIP = azureAddress(cmp.Or(r.text("callerIpAddress"), r.at("httpRequest").text("clientIpAddress"), claims.text("ipaddr")))

	// One operation writes a record when it starts and one when it ends. Only
	// the end is a change, but what was asked for often stands in the first:
	// https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-alert
	result := cmp.Or(azureWord(r, "resultType"), azureWord(r, "status"))
	set("result", result)
	call := ""
	if number := r.text("correlationId"); number != "" {
		call = strings.Join([]string{number, lower, strings.ToLower(r.text("resourceId"))}, "\x00")
	}
	switch strings.ToLower(result) {
	case "", "success", "succeeded", "0", "resolved":
		set("change_type", operation)
	case "failure", "failed", "error", "canceled", "cancelled":
		c.requests.ended(call)
		set("change_type", operation)
		set("error_code", cmp.Or(r.at("properties").text("statusCode"), azureWord(r, "subStatus"), r.text("resultSignature"), result))
		event.Type = "audit_log"
		return event
	default:
		if word := strings.ToLower(result); word == "start" || word == "started" {
			body := ""
			if request := azureRequest(r); request != nil {
				text, _ := json.Marshal(request)
				body = string(text)
			}
			c.requests.began(call, body)
		}
		set("started_action", operation)
		event.Type = "audit_log"
		return event
	}
	if strings.HasSuffix(lower, "/read") || strings.HasSuffix(lower, "/action") || !strings.Contains(lower, "/") {
		event.Type = "audit_log"
	}

	request := azureRequest(r)
	before, unclear := c.requests.ended(call)
	if request == nil && before != "" {
		_ = json.Unmarshal([]byte(before), &request)
	}
	if request != nil && len(before) <= maxCloudRequest {
		event.Details["request"] = map[string]any(request)
	} else if lower == "microsoft.authorization/roleassignments/write" || request == nil && azureOpenings[lower] {
		event.Details["request_recorded"] = false
		if unclear {
			event.Details["request_recorded"] = "unclear"
		}
	}
	about := request.at("properties")
	switch {
	case lower == "microsoft.network/networksecuritygroups/securityrules/write" && allowsIn(about):
		set("resource_type", "security_group")
		openRule(event, about.textOrFirst("sourceAddressPrefix", "sourceAddressPrefixes"), about.textOrFirst("destinationPortRange", "destinationPortRanges"))
	case lower == "microsoft.network/networksecuritygroups/write":
		set("resource_type", "security_group")
		rules, _ := about["securityRules"].([]any)
		for _, entry := range rules {
			rule, _ := entry.(map[string]any)
			if rule := record(rule).at("properties"); allowsIn(rule) {
				openRule(event, rule.textOrFirst("sourceAddressPrefix", "sourceAddressPrefixes"), rule.textOrFirst("destinationPortRange", "destinationPortRanges"))
			}
		}
	case lower == "microsoft.storage/storageaccounts/blobservices/containers/write":
		if open := strings.ToLower(about.text("publicAccess")); open == "container" || open == "blob" {
			set("resource_type", "storage_bucket")
			set("public_access", "true")
		}
	case lower == "microsoft.compute/virtualmachines/write":
		set("instance_type", about.at("hardwareProfile").text("vmSize"))
	}
	return event
}

func azureAddress(text string) string {
	if address := ipOnly(text); address != "" {
		return address
	}
	if host, _, ok := strings.Cut(text, ":"); ok { // some services add the port
		return ipOnly(host)
	}
	return ""
}

func azureRequest(r record) record {
	properties := r.at("properties")
	for _, place := range []record{properties, properties.at("eventProperties")} {
		for _, name := range []string{"requestbody", "requestBody"} {
			if text, ok := place[name].(string); ok && len(text) <= maxAzureRequest {
				var body record
				if json.Unmarshal([]byte(text), &body) == nil {
					return lowerNames(body, 0)
				}
			}
			if body := place.at(name); body != nil {
				return lowerNames(body, 0)
			}
		}
	}
	return nil
}

// lowerNames gives the fields of a request one spelling: some tools send
// "Properties", others "properties".
func lowerNames(fields record, depth int) record {
	out := make(record, len(fields))
	for name, value := range fields {
		if name != "" {
			name = strings.ToLower(name[:1]) + name[1:]
		}
		if inner, ok := value.(map[string]any); ok && depth < 6 {
			value = map[string]any(lowerNames(inner, depth+1))
		}
		out[name] = value
	}
	return out
}

func allowsIn(rule record) bool {
	return strings.EqualFold(rule.text("access"), "allow") && strings.EqualFold(rule.text("direction"), "inbound")
}

// openRule keeps the most dangerous pair of address and port for the check of
// firewall rules. One event holds one pair.
func openRule(event *core.SecurityEvent, addresses, ports []string) {
	for _, address := range addresses {
		switch strings.ToLower(address) {
		case "*", "internet", "any", "0.0.0.0/0", "::/0", "0.0.0.0", "::":
		default:
			continue
		}
		for _, port := range ports {
			port = worstPort(port)
			if old, _ := event.Details["port"].(string); old == "" || insidePort[port] && !insidePort[old] {
				event.Details["ingress_cidr"], event.Details["port"] = "0.0.0.0/0", port
			}
		}
		return // all open addresses are the same
	}
}

// insidePort lists ports that the check calls private, so that port 443 beside
// port 22 does not hide it.
var insidePort = map[string]bool{"22": true, "3389": true, "5985": true, "5986": true, "445": true, "1433": true, "3306": true, "5432": true,
	"6379": true, "27017": true, "9200": true, "2375": true, "10250": true, "*": true, "0-65535": true, "1-65535": true, "all": true}

// worstPort turns a range such as 20-30 into the private port inside it.
func worstPort(ports string) string {
	from, to, ok := strings.Cut(ports, "-")
	low, err := strconv.Atoi(from)
	high, err2 := strconv.Atoi(to)
	if !ok || err != nil || err2 != nil || insidePort[ports] {
		return ports
	}
	worst := 0
	for port := range insidePort {
		if n, err := strconv.Atoi(port); err == nil && n >= low && n <= high && (worst == 0 || n < worst) {
			worst = n
		}
	}
	if worst == 0 {
		return ports
	}
	return strconv.Itoa(worst)
}

func (r record) textOrFirst(one, many string) []string {
	var out []string
	if text := r.text(one); text != "" {
		out = append(out, text)
	}
	return append(out, r.every(many)...)
}

// every is list without its limit: what stands at the end counts as well. The
// size of a record limits it.
func (r record) every(key string) []string {
	var out []string
	items, _ := r[key].([]any)
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// buildDefenderAlert reads an alert that Microsoft Defender for Cloud wrote
// into the Activity Log.
func (c *JSONLogCollector) buildDefenderAlert(r record) *core.SecurityEvent {
	about := r.at("properties")
	if inner := about.at("eventProperties"); inner != nil {
		about = inner
	}
	level := about.text("severity", "Severity")
	rule := cmp.Or(r.at("eventName").text("value"), about.text("eventName", "alertName", "title"), r.text("description"))
	if level == "" || rule == "" {
		return nil
	}
	event := finding(severityWord(level), rule, level, "reported_by", "Microsoft Defender for Cloud", "resource", r.text("resourceId"),
		"finding_id", r.text("resourceId"), "user", about.text("userName"), "process_name", baseName(about.text("processName")))
	event.ObservationOnly = true
	event.Details["audit_record"] = true
	if result := cmp.Or(azureWord(r, "status"), r.text("resultType")); strings.EqualFold(result, "Resolved") || strings.EqualFold(result, "Dismissed") {
		event.Severity = core.SeverityInfo
	}
	return event
}

func severityWord(level string) core.Severity {
	switch strings.ToLower(level) {
	case "critical":
		return core.SeverityCritical
	case "high":
		return core.SeverityHigh
	case "medium":
		return core.SeverityMedium
	case "low":
		return core.SeverityLow
	}
	return core.SeverityInfo
}

// Microsoft Entra sends its logs through the same lists. The fields are those of
// https://learn.microsoft.com/en-us/graph/api/resources/signin and
// https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit
//
// The reader of entra.go says what a record means. Daily work has no meaning
// there, but the record stays for the rules that a company wrote itself.
func (c *JSONLogCollector) buildEntraEvent(r record) *core.SecurityEvent {
	p, signIn := r, false
	if inner := r.at("properties"); inner != nil {
		p = inner
	}
	var event *core.SecurityEvent
	if action := cmp.Or(p.text("activityDisplayName"), azureWord(r, "operationName")); p["status"] != nil && p.text("activityDisplayName") == "" {
		event, signIn = c.entraSignInRecord(p), true
	} else {
		event = c.entraChangeRecord(r, p, action)
	}
	event.ObservationOnly = true
	event.Details["audit_record"], event.Details["provider"] = true, "entra"
	event.SourceIP = cmp.Or(event.SourceIP, azureAddress(r.text("callerIpAddress")))

	var row entraRow
	text, err := json.Marshal(p)
	if err != nil || json.Unmarshal(text, &row) != nil {
		return event
	}
	if at, err := time.Parse(time.RFC3339, r.text("time")); err == nil && row.time().IsZero() {
		row.Created, row.At = at, at
	}
	if row.Interactive == nil && strings.EqualFold(azureWord(r, "category"), "NonInteractiveUserSignInLogs") {
		row.Interactive = new(bool)
	}
	c.entra.tag, c.entra.tenant = c.tag, strings.ToLower(r.text("tenantId"))
	meaning := c.entra.read(&row)
	if meaning == nil {
		return event
	}
	maps.Copy(event.Details, meaning.Details)
	if signIn && meaning.Type == "auth_attempt" && meaning.Details["warning"] == nil {
		return event // one more step, or a rule that said no
	}
	event.Type, event.Severity, event.Summary = meaning.Type, meaning.Severity, meaning.Summary
	event.SourceIP, event.UserAgent = cmp.Or(event.SourceIP, meaning.SourceIP), cmp.Or(event.UserAgent, meaning.UserAgent)
	return event
}

func (c *JSONLogCollector) entraSignInRecord(p record) *core.SecurityEvent {
	event := core.NewSecurityEvent(c.tag, "audit_log", core.SeverityInfo, "Microsoft Entra sign-in")
	user := p.text("userPrincipalName")
	for name, value := range map[string]string{
		"username": user, "user": user, "auth_scope": "entra", "method": p.text("authenticationRequirement"),
		"country_code": p.at("location").text("countryOrRegion"), "reason": p.at("status").text("failureReason"),
	} {
		if value != "" {
			event.Details[name] = cutTo(value, 8<<10)
		}
	}
	event.UserAgent = cutTo(p.text("userAgent"), 500)
	event.SourceIP = azureAddress(p.text("ipAddress"))
	return event
}

func (c *JSONLogCollector) entraChangeRecord(r, p record, action string) *core.SecurityEvent {
	event := core.NewSecurityEvent(c.tag, "config_change", core.SeverityInfo, cutTo(action, 500))
	set := func(name, value string) {
		if value != "" {
			event.Details[name] = cutTo(value, 8<<10)
		}
	}
	by := p.at("initiatedBy")
	set("change_type", action)
	set("user", cmp.Or(by.at("user").text("userPrincipalName", "id"), by.at("app").text("displayName", "servicePrincipalId", "appId")))
	event.SourceIP = azureAddress(by.at("user").text("ipAddress"))

	var names, before, after []string
	targets, _ := p["targetResources"].([]any)
	for _, entry := range targets[:min(len(targets), 20)] {
		target, _ := entry.(map[string]any)
		if name := record(target).text("userPrincipalName", "displayName", "id"); name != "" {
			names = append(names, name)
		}
		changes, _ := target["modifiedProperties"].([]any)
		for _, entry := range changes[:min(len(changes), 50)] {
			change, _ := entry.(map[string]any)
			name := record(change).text("displayName")
			if was := entraValue(change["oldValue"]); was != "" {
				before = append(before, name+"="+was)
			}
			if now := entraValue(change["newValue"]); now != "" {
				after = append(after, name+"="+now)
			}
		}
	}
	set("resource", strings.Join(names, ","))
	set("old_value", strings.Join(before, "; "))
	set("new_value", strings.Join(after, "; "))
	if result := cmp.Or(p.text("result"), r.text("resultType")); result != "" && !strings.EqualFold(result, "success") && result != "0" {
		event.Type = "audit_log"
		set("error_code", cmp.Or(p.text("resultReason"), result))
	}
	return event
}

// entraValue reads a value that is JSON inside text, as "\"Global Administrator\"".
func entraValue(value any) string {
	text, _ := value.(string)
	var inner string
	if json.Unmarshal([]byte(text), &inner) == nil {
		return inner
	}
	return text
}
