package collect

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// JSONLogCollector tails JSON-line log files (CloudTrail, k8s audit, etc.)
// and emits canonical events. It auto-detects the log format from field names.
type JSONLogCollector struct {
	path string
	tag  string
	stop func()
}

func NewJSONLogCollector(path, tag string) *JSONLogCollector {
	if tag == "" {
		tag = "jsonlog"
	}
	return &JSONLogCollector{path: path, tag: tag}
}

func (c *JSONLogCollector) Name() string { return "jsonlog:" + c.path }

func (c *JSONLogCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	entra := entraMapper{tag: c.tag}
	stop, err := tailFileWithReceipts(ctx, c.path, c.tag, func(line string) bool {
		found := false
		for _, event := range c.entraEvents(&entra, line) {
			found = publishCollectedEvent(bus, event, logger) || found
		}
		var raw map[string]interface{}
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return found // a list, or no JSON at all
		}

		event := c.classifyAndBuild(raw)
		if event == nil {
			return false
		}

		event.Source = "collector:" + c.tag
		// Characters such as < take six bytes in the stored record, so a line far
		// below the bus limit can still pass it. Details already hold the line.
		if len(line) <= 256<<10 {
			event.RawData = []byte(line)
		}
		if len(line) > 64<<10 {
			cutLongDetails(event, 700<<10-len(event.RawData)*4/3)
		}
		return publishCollectedEvent(bus, event, logger)
	}, nil, logger)
	c.stop = stop
	return err
}

// entraEvents reads exported records of Microsoft Entra ID. The line itself is
// passed on as before too, because detection rules of the user read its fields.
func (c *JSONLogCollector) entraEvents(m *entraMapper, line string) (events []*core.SecurityEvent) {
	rows, tenant := entraRecords([]byte(line))
	m.tenant = strings.ToLower(tenant)
	for i := range rows {
		events = append(events, m.events(&rows[i])...)
	}
	return events
}

// cutLongDetails shortens the longest fields until the record fits.
func cutLongDetails(event *core.SecurityEvent, limit int) {
	for keep := 64 << 10; keep >= 1<<10; keep /= 4 {
		if all, err := json.Marshal(event.Details); err != nil || len(all) <= limit {
			return
		}
		for key, value := range event.Details {
			text, ok := value.(string)
			if !ok {
				encoded, err := json.Marshal(value)
				if err != nil || len(encoded) <= keep {
					continue
				}
				text = string(encoded)
			}
			if len(text) > keep {
				event.Details[key] = strings.ToValidUTF8(text[:keep], "")
				event.Details["record_cut"] = true
			}
		}
	}
	// Very many short fields: keep the shortest that fit together.
	size := map[string]int{}
	for key, value := range event.Details {
		encoded, _ := json.Marshal(map[string]any{key: value})
		size[key] = len(encoded)
	}
	for _, key := range slices.SortedFunc(maps.Keys(size), func(a, b string) int { return cmp.Compare(size[a], size[b]) }) {
		if limit -= size[key]; limit < 0 && key != "record_cut" {
			delete(event.Details, key)
			event.Details["record_cut"] = true
		}
	}
}

func (c *JSONLogCollector) classifyAndBuild(raw map[string]interface{}) *core.SecurityEvent {
	// CloudTrail detection: has "eventSource" and "eventName"
	if eventName, ok := raw["eventName"].(string); ok {
		return c.buildCloudTrailEvent(raw, eventName)
	}

	// Kubernetes audit: has "kind" == "Event" and "verb"
	if kind, ok := raw["kind"].(string); ok && kind == "Event" {
		return c.buildK8sAuditEvent(raw)
	}

	// Kubernetes audit v2: has "apiVersion" containing "audit"
	if apiVer, ok := raw["apiVersion"].(string); ok && strings.Contains(apiVer, "audit") {
		return c.buildK8sAuditEvent(raw)
	}

	// Generic: just forward as syslog_event with all fields in Details
	event := core.NewSecurityEvent(c.tag, "syslog_event", core.SeverityInfo, "json log entry")
	for k, v := range raw {
		event.Details[k] = v
	}
	return event
}

const maxCloudRequest = 32 << 10

// readCall names calls that only look. routineWrite names the writes that
// machines repeat all day without changing how anything is set up.
var (
	readCall     = regexp.MustCompile(`^(Get|List|Describe|Head|BatchGet|Lookup)([A-Z0-9_]|$)`)
	routineWrite = regexp.MustCompile(`^(CreateLogStream|PutLogEvents|UpdateInstanceInformation)$`)
)

// cloudNames are the request fields that name what a call was about, the most
// telling first.
var cloudNames = []string{
	"secretId", "secretIdList", "keyId", "functionName", "instanceId", "instancesSet",
	"roleName", "userName", "groupName",
	"dBSnapshotIdentifier", "dBClusterSnapshotIdentifier", "dBInstanceIdentifier", "dBClusterIdentifier",
	"snapshotId", "volumeId", "imageId", "recoveryPointArn", "backupVaultName", "trailName",
	"tableName", "queueUrl", "topicArn", "repositoryName", "logGroupName", "clusterName", "clusterIdentifier",
	"groupId", "detectorId", "configurationRecorderName", "deliveryChannelName", "flowLogIds", "stackName",
	"hostedZoneId", "distributionId", "loadBalancerName", "loadBalancerArn", "cacheClusterId", "fileSystemId",
	"restApiId", "policyArn", "roleArn", "resourceArn", "arn", "name", "names", "path", "id",
}

// cloudField finds a field whatever way its name is cased.
func cloudField(fields map[string]any, name string) any {
	if value, ok := fields[name]; ok {
		return value
	}
	for key, value := range fields {
		if strings.EqualFold(key, name) {
			return value
		}
	}
	return nil
}

// cloudText turns a request field into a name. Lists give their first few.
func cloudText(value any, depth int) string {
	switch v := value.(type) {
	case string:
		return v
	case []any:
		var names []string
		for _, item := range v[:min(len(v), 5)] {
			if name := cloudText(item, depth+1); name != "" {
				names = append(names, name)
			}
		}
		return strings.Join(names, ",")
	case map[string]any:
		if depth < 3 {
			if items := cloudField(v, "items"); items != nil {
				return cloudText(items, depth+1)
			}
			return cloudText(cloudField(v, "instanceId"), depth+1)
		}
	}
	return ""
}

// cloudResource names the thing a call was about. The service alone would make
// sixty secrets or buckets look like one.
func cloudResource(raw, request map[string]any, service string) string {
	name := ""
	// A stored object lists its encryption key too, so the request goes first.
	if bucket := cloudText(cloudField(request, "bucketName"), 0); bucket != "" {
		name = bucket
		if key := cloudText(cloudField(request, "key"), 0); key != "" {
			name += "/" + key
		}
	}
	if list, _ := raw["resources"].([]any); name == "" {
		for _, item := range list[:min(len(list), 20)] {
			entry, _ := item.(map[string]any)
			arn := cloudText(cloudField(entry, "ARN"), 0)
			if strings.HasPrefix(arn, "arn:aws:kms:") && !strings.HasPrefix(service, "kms.") {
				continue
			}
			if len(arn) > len(name) { // an object rather than its bucket
				name = arn
			}
		}
	}
	for _, field := range cloudNames {
		if name != "" {
			break
		}
		name = cloudText(cloudField(request, field), 0)
		// One group holds many streams.
		if name != "" && field == "logGroupName" {
			if stream := cloudText(cloudField(request, "logStreamName"), 0); stream != "" {
				name += "/" + stream
			}
		}
	}
	if name == "" { // a new machine has its number only in the answer
		response, _ := raw["responseElements"].(map[string]any)
		name = cloudText(cloudField(response, "instancesSet"), 0)
	}
	if len(name) > core.ShortText {
		name = strings.ToValidUTF8(name[:core.ShortText], "")
	}
	return name
}

func (c *JSONLogCollector) buildCloudTrailEvent(raw map[string]interface{}, eventName string) *core.SecurityEvent {
	eventType := "config_change"
	severity := core.SeverityInfo
	summary := eventName

	lowerName := strings.ToLower(eventName)
	consoleLoginLike := strings.HasPrefix(lowerName, "console") && strings.Contains(lowerName, "login")

	// Looking at things changes nothing, and neither does writing data into them.
	reading := raw["readOnly"] == true || raw["readOnly"] == "true" || readCall.MatchString(eventName)
	dataOnly := raw["eventCategory"] == "Data" || raw["managementEvent"] == false || routineWrite.MatchString(eventName)

	// Classify by CloudTrail event name
	switch {
	case consoleLoginLike:
		// Only the sign-in service reports this outcome. The absence of an error
		// code is not proof of success; CloudTrail failures often have none.
		eventType = "syslog_event"
		source := raw["eventSource"]
		if eventName == "ConsoleLogin" && (source == "signin.amazonaws.com" || source == "signin.amazonaws.com.cn") {
			response, _ := raw["responseElements"].(map[string]interface{})
			switch response["ConsoleLogin"] {
			case "Failure":
				eventType, severity = "auth_failure", core.SeverityMedium
			case "Success":
				noCode := raw["errorCode"] == nil || raw["errorCode"] == ""
				noMessage := raw["errorMessage"] == nil || raw["errorMessage"] == ""
				if noCode && noMessage {
					eventType = "auth_success"
				}
			}
		}
	case reading:
		eventType = "audit_log"
	case strings.Contains(lowerName, "createuser") || strings.Contains(lowerName, "attachpolicy"):
		eventType = "role_change"
		severity = core.SeverityMedium
	case strings.Contains(lowerName, "authorize") || strings.Contains(lowerName, "security"):
		eventType = "config_change"
		severity = core.SeverityMedium
	case strings.Contains(lowerName, "delete") || strings.Contains(lowerName, "terminate"):
		eventType = "config_change"
		severity = core.SeverityMedium
	}
	if dataOnly && eventType == "config_change" {
		eventType = "audit_log"
	}

	event := core.NewSecurityEvent(c.tag, eventType, severity, summary)
	// A line of the provider's log is not a visit to this computer.
	event.Details["audit_record"] = true
	// A tailed cloud sign-in describes a remote account, not authorization to
	// lock out local users or clear local authentication history.
	if consoleLoginLike {
		event.ObservationOnly = true
		if eventType == "auth_success" || eventType == "auth_failure" {
			event.Details["auth_scope"] = "aws_console"
		}
	}

	// Extract common CloudTrail fields
	if src, ok := raw["sourceIPAddress"].(string); ok {
		event.SourceIP = src
	}
	if ua, ok := raw["userAgent"].(string); ok {
		event.UserAgent = ua
	}
	service, _ := raw["eventSource"].(string)
	if service != "" {
		event.Details["service"] = service
	}
	asked, _ := raw["requestParameters"].(map[string]interface{})
	if resource := cloudResource(raw, asked, service); resource != "" {
		event.Details["resource"] = resource
	}
	if size := cloudText(cloudField(asked, "instanceType"), 0); size != "" {
		event.Details["instance_type"] = size
	}
	event.Details["change_type"] = eventName
	for detail, name := range map[string]string{"region": "awsRegion", "error_code": "errorCode"} {
		if value, ok := raw[name].(string); ok && value != "" {
			event.Details[detail] = value
		}
	}
	// What was asked for tells a harmless change from a dangerous one.
	if request, ok := raw["requestParameters"].(map[string]interface{}); ok {
		if data, err := json.Marshal(request); err == nil && len(data) <= maxCloudRequest {
			event.Details["request"] = request
		}
		if policy, ok := request["policyDocument"].(string); ok && len(policy) <= maxCloudRequest {
			event.Details["policy_document"] = policy
		}
	}

	// Which account the record belongs to and which one acted tell an outside
	// account from the own one, also when the record names no user.
	if account, ok := raw["recipientAccountId"].(string); ok && account != "" {
		event.Details["recipient_account"] = account
	}
	// Extract user identity
	if identity, ok := raw["userIdentity"].(map[string]interface{}); ok {
		if account, ok := identity["accountId"].(string); ok && account != "" {
			event.Details["actor_account"] = account
		}
		if arn, ok := identity["arn"].(string); ok {
			event.Details["user"] = arn
			if arn != "" && (eventType == "auth_success" || eventType == "auth_failure") {
				event.Details["username"] = arn
			}
		}
		if utype, ok := identity["type"].(string); ok {
			event.Details["identity_type"] = utype
			// A cloud service acting by itself has no account, only its own name.
			if by, _ := identity["invokedBy"].(string); utype == "AWSService" && event.Details["user"] == nil && by != "" {
				event.Details["user"] = by
			}
		}
	}

	return event
}

func (c *JSONLogCollector) buildK8sAuditEvent(raw map[string]interface{}) *core.SecurityEvent {
	verb, _ := raw["verb"].(string)
	severity := core.SeverityInfo

	eventType := "config_change"
	summary := "k8s " + verb

	// Extract resource info
	if objRef, ok := raw["objectRef"].(map[string]interface{}); ok {
		resource, _ := objRef["resource"].(string)
		ns, _ := objRef["namespace"].(string)
		name, _ := objRef["name"].(string)
		summary = "k8s " + verb + " " + resource + "/" + name
		if ns != "" {
			summary += " in " + ns
		}
	}

	// Classify sensitive operations
	lowerVerb := strings.ToLower(verb)
	switch {
	case lowerVerb == "delete":
		severity = core.SeverityMedium
	case lowerVerb == "create" || lowerVerb == "patch" || lowerVerb == "update":
		severity = core.SeverityLow
	}

	// Detect sensitive resources
	if objRef, ok := raw["objectRef"].(map[string]interface{}); ok {
		resource, _ := objRef["resource"].(string)
		lowerRes := strings.ToLower(resource)
		if lowerRes == "secrets" || lowerRes == "clusterroles" || lowerRes == "clusterrolebindings" {
			severity = core.SeverityMedium
			if lowerVerb == "delete" || lowerVerb == "create" {
				severity = core.SeverityHigh
			}
		}
	}

	if lowerVerb == "get" || lowerVerb == "list" || lowerVerb == "watch" {
		eventType = "audit_log"
	}
	event := core.NewSecurityEvent(c.tag, eventType, severity, summary)

	// Copy all fields to Details
	for k, v := range raw {
		event.Details[k] = v
	}
	event.Details["audit_record"] = true

	// Extract user
	if user, ok := raw["user"].(map[string]interface{}); ok {
		if username, ok := user["username"].(string); ok {
			event.Details["user"] = username
		}
	}

	// Extract source IP
	if ips, ok := raw["sourceIPs"].([]interface{}); ok && len(ips) > 0 {
		if ip, ok := ips[0].(string); ok {
			event.SourceIP = ip
		}
	}

	return event
}

func (c *JSONLogCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}
