package collect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const entraPerson = `{"user":{"id":"1","userPrincipalName":"ana@example.com","ipAddress":"203.0.113.9"}}`

// entraRole is a directory record that gives a role.
func entraRole(operation, by, role string) string {
	return `{"time":"2027-01-01T00:00:00Z","resourceId":"/tenants/t/providers/Microsoft.aadiam","operationName":"` + operation + `","category":"AuditLogs","callerIpAddress":"203.0.113.9","properties":{"activityDisplayName":"` + operation + `","loggedByService":"Core Directory","result":"success","initiatedBy":` + by +
		`,"targetResources":[{"type":"User","userPrincipalName":"eve@example.com","modifiedProperties":[{"displayName":"Role.DisplayName","oldValue":null,"newValue":"\"` + role + `\""}]},{"type":"Role"}]}}`
}

// auditKinds holds one record of every kind that comes from somebody else's log.
func auditKinds() map[string]string {
	signIn := `{"time":"2027-01-01T00:00:00Z","resourceId":"/tenants/t/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"SignInLogs","callerIpAddress":"203.0.113.9","properties":{"userPrincipalName":"ana@example.com","ipAddress":"203.0.113.9","status":{"errorCode":50126}}}`
	binds := auditCall{user: "ana@example.com", verb: "create", kind: "clusterrolebindings", group: "rbac.authorization.k8s.io", name: "x", body: binding("cluster-admin", subject("User", "eve"))}.line()
	trail := func(name, source, more string) string {
		return `{"eventVersion":"1.11","eventName":"` + name + `","eventSource":"` + source + `.amazonaws.com","awsRegion":"eu-west-1","sourceIPAddress":"203.0.113.9","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/ana","userName":"ana"},"eventTime":"2027-01-01T00:00:00Z"` + more + `}`
	}
	wrapped, _ := json.Marshal(binds)
	return map[string]string{
		"cloudtrail change":   trail("AttachUserPolicy", "iam", `,"requestParameters":{"userName":"ana","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}`),
		"cloudtrail read":     trail("GetSecretValue", "secretsmanager", `,"readOnly":true,"requestParameters":{"secretId":"a"}`),
		"cloudtrail sign-in":  trail("ConsoleLogin", "signin", `,"responseElements":{"ConsoleLogin":"Failure"}`),
		"azure change":        azureStored("Microsoft.Authorization/roleAssignments/write", "Success", requestBody(`{"properties":{"principalId":"q","roleDefinitionId":"/x/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}}`)),
		"azure refused":       azureStored("Microsoft.Authorization/roleAssignments/write", "Failure", ""),
		"azure list":          azureListed("Microsoft.Storage/storageAccounts/delete", "Succeeded", ""),
		"entra sign-in":       signIn,
		"entra role":          entraRole("Add member to role", entraPerson, "Global Administrator"),
		"entra other":         strings.ReplaceAll(entraRole("Update policy", entraPerson, "x"), "Role.DisplayName", "State"),
		"defender":            `{"time":"2027-01-01T00:00:00Z","resourceId":"/subscriptions/s/alerts/1","operationName":"Microsoft.Security/locations/alerts/activate/action","category":"Security","resultType":"Active","properties":{"eventProperties":{"severity":"High","alertName":"Mining program","userName":"ana","processName":"C:\\x\\miner.exe"}}}`,
		"google change":       google("cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/p", delta(grant("ADD", "roles/owner", "user:eve@example.net"))),
		"google sign-in":      google("login.googleapis.com", "google.login.LoginService.loginFailure", "organizations/1", ""),
		"kubernetes":          binds,
		"kubernetes on azure": `{"time":"2027-01-01T00:00:00Z","resourceId":"/SUBSCRIPTIONS/S/MANAGEDCLUSTERS/C","category":"kube-audit","operationName":"Microsoft.ContainerService/managedClusters/diagnosticLogs/Read","properties":{"log":` + string(wrapped) + `}}`,
		"kubernetes on google": google("k8s.io", "io.k8s.authorization.rbac.v1.clusterrolebindings.create", "rbac.authorization.k8s.io/v1/clusterrolebindings/x",
			`,"request":`+binding("cluster-admin", subject("User", "eve"))),
		"guardduty":    guardDuty("1", 9.5, ""),
		"security hub": securityHub("1", "CRITICAL", ""),
	}
}

// actedOn gives what a preset would do to this computer for some alerts.
func actedOn(preset string, alerts ...*core.Alert) (done []string) {
	cfg := core.DefaultConfig()
	cfg.Enforcement = &core.EnforcementConfig{Enabled: true, DryRun: true, Preset: preset}
	re := core.NewResponseEngine(zerolog.Nop(), nil, core.NewAlertPipeline(zerolog.Nop(), 1000), cfg)
	for _, a := range alerts {
		re.HandleAlertForTest(a)
	}
	for _, r := range re.GetRecords(1000, "") {
		if r.Action != core.ActionLog && r.Action != core.ActionWebhook && r.Status != core.ActionStatusSkipped {
			done = append(done, fmt.Sprintf("%s: %s %s", r.Module, r.Action, r.Target))
		}
	}
	return done
}

// worstAlerts are the alerts that each module with a policy could make of event.
func worstAlerts(preset string, event *core.SecurityEvent) (alerts []*core.Alert) {
	for module := range core.GetPresetPolicies(preset) {
		made := core.NewDerivedEvent(event, module, "x", core.SeverityCritical, "x")
		made.SourceIP = event.SourceIP
		a := core.NewAlert(made, "x", "x")
		a.Metadata["username"], a.Metadata["file_path"], a.Metadata["process_id"] = "ana", "/tmp/x", "4242"
		alerts = append(alerts, a)
	}
	return alerts
}

// An address in the log of a cloud or a cluster called that cloud. Blocking it
// here protects nothing and can lock out an administrator.
func TestNoPresetActsOnAuditRecords(t *testing.T) {
	for _, preset := range core.ValidPresets() {
		// The same alerts about this computer show that the test can fail.
		event := core.NewSecurityEvent("fixture", "auth_failure", core.SeverityCritical, "x")
		event.SourceIP = "203.0.113.9"
		done := strings.Join(actedOn(preset, worstAlerts(preset, event)...), ", ")
		if strings.Contains(done, "block_ip 203.0.113.9") != (preset != core.PresetLax) {
			t.Errorf("%s: on an ordinary event: %s", preset, done)
		}
		for kind, line := range auditKinds() {
			for _, event := range readLines(t, line) {
				if event.Details["audit_record"] != true || !event.ObservationOnly {
					t.Errorf("%s: audit record %v, observation only %v", kind, event.Details["audit_record"], event.ObservationOnly)
				}
				if done := actedOn(preset, append(worstAlerts(preset, event), alertsOf(t, []*core.SecurityEvent{event})...)...); len(done) > 0 {
					t.Errorf("%s, %s: %v", preset, kind, done)
				}
			}
		}
	}
}
