package collect

import (
	"cmp"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Google Cloud audit logs, as in
// https://docs.cloud.google.com/logging/docs/audit/understanding-audit-logs and
// https://docs.cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog

func isGoogle(raw record) bool { return raw.at("protoPayload").text("methodName") != "" }

var (
	googleVersion = regexp.MustCompile(`(?i)^(v\d\w*|alpha|beta)\.`) // v1.compute.instances.insert
	googleRead    = regexp.MustCompile(`^(?i:get|list|aggregatedList|search|query|batchGet|testIamPermissions|lookup|read)([A-Z0-9]|$)`)
)

// googleCodes are the numbers of google.rpc.Code.
var googleCodes = map[float64]string{1: "CANCELLED", 3: "INVALID_ARGUMENT", 5: "NOT_FOUND", 6: "ALREADY_EXISTS", 7: "PERMISSION_DENIED",
	8: "RESOURCE_EXHAUSTED", 9: "FAILED_PRECONDITION", 16: "UNAUTHENTICATED"}

func (c *JSONLogCollector) buildGoogleEvent(r record) *core.SecurityEvent {
	p := r.at("protoPayload")
	service, method := p.text("serviceName"), p.text("methodName")
	switch {
	case service == "k8s.io":
		event := c.buildK8sAuditEvent(fromGKE(r))
		event.Details["service"] = service
		return event
	case service == "login.googleapis.com":
		return c.buildGoogleSignIn(p, method)
	}
	method = googleVersion.ReplaceAllString(method, "")
	event := core.NewSecurityEvent(c.tag, "config_change", core.SeverityInfo, cutTo(method, 500))
	set := func(name, value string) {
		if value != "" {
			event.Details[name] = value
		}
	}
	event.Details["audit_record"] = true
	who := p.at("authenticationInfo")
	labels := r.at("resource", "labels")
	set("provider", "gcp")
	set("service", service)
	set("user", who.text("principalEmail", "principalSubject"))
	set("principal_id", who.text("principalSubject"))
	set("resource", p.text("resourceName"))
	set("region", cmp.Or(labels.text("location", "region"), zoneRegion(labels.text("zone"))))
	event.SourceIP = ipOnly(p.at("requestMetadata").text("callerIp")) // "private" and "gce-internal-ip" are no addresses
	event.UserAgent = cutTo(p.at("requestMetadata").text("callerSuppliedUserAgent"), 500)

	if code, _ := p.at("status")["code"].(float64); code != 0 {
		event.Type = "audit_log"
		set("change_type", method)
		set("error_code", cmp.Or(googleCodes[code], "code "+p.at("status").text("code")))
		return event
	}
	// Long work writes one record at the start and one at the end.
	if work := r.at("operation"); work["first"] == true && work["last"] != true {
		event.Type = "audit_log"
		set("started_action", method)
		return event
	}
	set("change_type", method)
	short := method[strings.LastIndexByte(method, '.')+1:]
	log := r.text("logName")
	if googleRead.MatchString(short) || strings.HasSuffix(log, "data_access") || strings.HasSuffix(log, "system_event") || strings.HasSuffix(log, "policy") {
		event.Type = "audit_log"
	}

	request := p.at("request")
	switch lower := strings.ToLower(method); {
	case strings.HasPrefix(strings.ToLower(short), "setiam"):
		// The request holds the whole list of rights, old ones too. Only what
		// was added tells what this call did.
		added, known := addedBindings(p)
		if known {
			event.Details["request"] = map[string]any{"added": added}
		} else {
			event.Details["request_recorded"] = false
		}
	case lower == "compute.firewalls.insert" || lower == "compute.firewalls.patch" || lower == "compute.firewalls.update":
		set("resource_type", "security_group")
		if kind := request.text("direction"); (kind == "" || strings.EqualFold(kind, "INGRESS")) && request["disabled"] != true {
			allowed, _ := request["alloweds"].([]any)
			if allowed == nil {
				allowed, _ = request["allowed"].([]any)
			}
			for _, entry := range allowed[:min(len(allowed), 100)] {
				entry, _ := entry.(map[string]any)
				ports := record(entry).every("ports")
				if len(ports) == 0 {
					ports = []string{"all"}
				}
				if name := strings.ToLower(record(entry).text("IPProtocol")); name == "all" || name == "tcp" || name == "6" {
					openRule(event, request.every("sourceRanges"), ports)
				}
			}
		}
	case request != nil:
		if body, err := json.Marshal(request); err == nil && len(body) <= maxCloudRequest {
			event.Details["request"] = map[string]any(request)
		}
		if size := request.text("machineType"); size != "" {
			set("instance_type", baseName(size))
		}
	}
	return event
}

func zoneRegion(zone string) string {
	if at := strings.LastIndexByte(zone, '-'); at > 0 {
		return zone[:at]
	}
	return zone
}

// addedBindings lists the rights that a call gave. known is false when the
// record does not say what changed.
func addedBindings(p record) (added []any, known bool) {
	for _, place := range []record{p.at("serviceData", "policyDelta"), p.at("metadata", "policyDelta"), p.at("serviceData", "iamPolicyDelta")} {
		changes, ok := place["bindingDeltas"].([]any)
		if !ok {
			continue
		}
		known = true
		for _, entry := range changes {
			change, _ := entry.(map[string]any)
			if record(change).text("action") == "ADD" {
				added = append(added, map[string]any{"role": change["role"], "member": change["member"]})
			}
		}
	}
	return added[:min(len(added), 200)], known && len(added) <= 200
}

// buildGoogleSignIn reads the sign-ins of Google Workspace and Cloud Identity.
// https://docs.cloud.google.com/logging/docs/audit/gsuite-audit-logging
func (c *JSONLogCollector) buildGoogleSignIn(p record, method string) *core.SecurityEvent {
	event := core.NewSecurityEvent(c.tag, "audit_log", core.SeverityInfo, cutTo(method, 500))
	user := p.at("authenticationInfo").text("principalEmail")
	if user != "" {
		switch method {
		case "google.login.LoginService.loginSuccess":
			event.Type = "auth_success"
		case "google.login.LoginService.loginFailure":
			event.Type = "auth_failure"
		}
		event.Details["username"], event.Details["user"] = user, user
	}
	event.ObservationOnly = true
	event.Details["auth_scope"] = "google_workspace"
	event.Details["audit_record"] = true
	event.Details["provider"] = "gcp"
	event.SourceIP = ipOnly(p.at("requestMetadata").text("callerIp"))
	return event
}
