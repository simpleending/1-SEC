package collect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// Forms from https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema :
// what a storage account or an Event Hub gets, and what the API and the command line give.

func azureStored(operation, result, more string) string {
	return `{"time":"2027-01-01T00:00:00.0000000Z","resourceId":"/SUBSCRIPTIONS/S/RESOURCEGROUPS/G/PROVIDERS/X/Y","operationName":"` + operation + `","category":"Administrative","resultType":"` + result + `","resultSignature":"` + result + `.","callerIpAddress":"203.0.113.9","correlationId":"c","identity":{"authorization":{"scope":"/subscriptions/s","action":"` + operation + `","evidence":{"role":"Owner","roleDefinitionId":"8e3af657a8ff443ca75c2fe8c4bcb635","principalId":"p"}},"claims":{"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn":"ana@example.com","ipaddr":"203.0.113.9"}},"level":"Information","location":"global"` + more + `}`
}

func azureListed(operation, status, more string) string {
	return `{"authorization":{"action":"` + operation + `","role":"Owner","scope":"/subscriptions/s"},"caller":"ana@example.com","category":{"value":"Administrative"},"claims":{"ipaddr":"203.0.113.9"},"eventTimestamp":"2027-01-01T00:00:00Z","httpRequest":{"clientIpAddress":"203.0.113.9","method":"PUT"},"operationName":{"value":"` + operation + `","localizedValue":"x"},"resourceId":"/subscriptions/s/resourceGroups/g/providers/x/y","status":{"value":"` + status + `"},"subStatus":{"value":"Created"},"subscriptionId":"s"` + more + `}`
}

func requestBody(body string) string {
	text, _ := json.Marshal(body)
	return `,"properties":{"statusCode":"Created","requestbody":` + string(text) + `}`
}

func google(service, method, resource, more string) string {
	return `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"ana@example.com"},"requestMetadata":{"callerIp":"203.0.113.9","callerSuppliedUserAgent":"gcloud"},"serviceName":"` + service + `","methodName":"` + method + `","resourceName":"` + resource + `"` + more + `},"insertId":"i","resource":{"type":"project","labels":{"project_id":"p","zone":"europe-west1-b"}},"timestamp":"2027-01-01T00:00:00Z","severity":"NOTICE","logName":"projects/p/logs/cloudaudit.googleapis.com%2Factivity"}`
}

func delta(changes ...string) string {
	return `,"serviceData":{"@type":"type.googleapis.com/google.iam.v1.logging.AuditData","policyDelta":{"bindingDeltas":[` + strings.Join(changes, ",") + `]}}`
}

func grant(action, role, member string) string {
	return fmt.Sprintf(`{"action":%q,"role":%q,"member":%q}`, action, role, member)
}

func TestProviderAttacks(t *testing.T) {
	const assign = "Microsoft.Authorization/roleAssignments/write"
	owner := requestBody(`{"Id":"x","Properties":{"PrincipalId":"q","RoleDefinitionId":"/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}}`)
	rule := func(source, port string) string {
		return requestBody(`{"properties":{"access":"Allow","direction":"Inbound","sourceAddressPrefix":"` + source + `","destinationPortRange":"` + port + `"}}`)
	}
	for name, c := range map[string]struct{ line, want string }{
		"Azure, recording off":         {azureStored("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "Success", ""), "HIGH cloud_logging_stopped"},
		"Azure, recording off, API":    {azureListed("Microsoft.Insights/diagnosticSettings/delete", "Succeeded", ""), "HIGH cloud_logging_stopped"},
		"Azure, recording off, list":   {`{"records":[` + azureStored("Microsoft.Insights/diagnosticSettings/delete", "Success", "") + `]}`, "HIGH cloud_logging_stopped"},
		"Azure, command line list":     {`[` + azureListed("Microsoft.Insights/diagnosticSettings/delete", "Succeeded", "") + `]`, "HIGH cloud_logging_stopped"},
		"Azure, administrator":         {azureStored(assign, "Success", owner), "HIGH cloud_admin_granted"},
		"Azure, administrator, API":    {azureListed(assign, "Succeeded", owner), "HIGH cloud_admin_granted"},
		"Azure, rights unknown":        {strings.Replace(azureStored(assign, "Success", ""), "/PROVIDERS/X/Y", "/PROVIDERS/MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/1", 1), "MEDIUM cloud_rights_unknown"},
		"Azure, disk handed out":       {azureStored("Microsoft.Compute/snapshots/beginGetAccess/action", "Success", ""), "MEDIUM cloud_disk_shared"},
		"Azure, remote access opened":  {azureStored("Microsoft.Network/networkSecurityGroups/securityRules/write", "Success", rule("*", "3389")), "CRITICAL open_security_group"},
		"Azure, a range with SSH":      {azureStored("Microsoft.Network/networkSecurityGroups/securityRules/write", "Success", rule("Internet", "20-30")), "CRITICAL open_security_group"},
		"Azure, storage opened":        {azureListed("Microsoft.Storage/storageAccounts/blobServices/containers/write", "Succeeded", requestBody(`{"properties":{"publicAccess":"Container"}}`)), "CRITICAL public_bucket"},
		"Google, recording off":        {google("logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink", "projects/p/sinks/s", ""), "HIGH cloud_logging_stopped"},
		"Google, owner":                {google("cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/p", delta(grant("ADD", "roles/owner", "user:eve@example.net"))), "HIGH cloud_admin_granted"},
		"Google, owner after a change": {google("cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/p", delta(grant("REMOVE", "roles/viewer", "user:a@example.net"), grant("ADD", "roles/owner", "user:eve@example.net"))), "HIGH cloud_admin_granted"},
		"Google, rights unknown":       {google("cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/p", ""), "MEDIUM cloud_rights_unknown"},
		"Google, files for everyone":   {google("storage.googleapis.com", "storage.setIamPermissions", "projects/_/buckets/b", delta(grant("ADD", "roles/storage.objectViewer", "allUsers"))), "HIGH public_bucket"},
		"Google, database port":        {google("compute.googleapis.com", "v1.compute.firewalls.insert", "projects/p/global/firewalls/f", `,"request":{"direction":"INGRESS","sourceRanges":["0.0.0.0/0"],"alloweds":[{"IPProtocol":"tcp","ports":["443","5432"]}]}`), "CRITICAL open_security_group"},
		"Google, coins":                {google("compute.googleapis.com", "v1.compute.instances.insert", "projects/p/zones/z/instances/i", `,"request":{"machineType":"zones/z/machineTypes/n2-standard-8","metadata":{"items":[{"key":"startup-script","value":"./xmrig -o pool.example.net:3333"}]}}`), "HIGH cloud_mining"},
		"Defender":                     {`{"category":{"value":"Security"},"eventTimestamp":"2027-01-01T00:00:00Z","eventName":{"value":"Suspicious double extension file executed"},"operationName":{"value":"Microsoft.Security/locations/alerts/activate/action"},"resourceId":"/subscriptions/s/alerts/1","status":{"value":"Active"},"subscriptionId":"s","properties":{"Severity":"High","userName":"u"}}`, "HIGH external_finding_match"},
		"Entra, administrator":         {`{"records":[{"time":"2027-01-01T00:00:00Z","resourceId":"/tenants/t/providers/Microsoft.aadiam","operationName":"Add member to role","category":"AuditLogs","properties":{"activityDisplayName":"Add member to role","result":"success","initiatedBy":{"user":{"userPrincipalName":"ana@example.com","ipAddress":"203.0.113.9"}},"targetResources":[{"type":"User","userPrincipalName":"eve@example.com","modifiedProperties":[{"displayName":"Role.DisplayName","oldValue":null,"newValue":"\"Global Administrator\""}]}]}}]}`, "HIGH privilege_escalation"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := strings.Join(loudLines(t, c.line), ","); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestProviderOrdinary(t *testing.T) {
	const assign = "Microsoft.Authorization/roleAssignments/write"
	reader := requestBody(`{"Properties":{"PrincipalId":"q","RoleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"}}`)
	owner := requestBody(`{"Properties":{"RoleDefinitionId":"8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}}`)
	for name, line := range map[string]string{
		"Azure, refused":              azureStored(assign, "Failure", owner),
		"Azure, refused, API":         azureListed(assign, "Failed", owner),
		"Azure, only the start":       azureStored(assign, "Start", owner),
		"Azure, only the start, API":  azureListed("Microsoft.Insights/diagnosticSettings/delete", "Started", ""),
		"Azure, accepted":             azureListed("Microsoft.Insights/diagnosticSettings/delete", "Accepted", ""),
		"Azure, reader, by an owner":  azureStored(assign, "Success", reader),
		"Azure, one machine":          azureStored("Microsoft.Compute/virtualMachines/write", "Success", requestBody(`{"properties":{"hardwareProfile":{"vmSize":"Standard_B2s"}}}`)),
		"Azure, web port":             azureStored("Microsoft.Network/networkSecurityGroups/securityRules/write", "Success", requestBody(`{"properties":{"access":"Allow","direction":"Inbound","sourceAddressPrefix":"*","destinationPortRange":"443"}}`)),
		"Azure, door closed":          azureStored("Microsoft.Network/networkSecurityGroups/securityRules/write", "Success", requestBody(`{"properties":{"access":"Deny","direction":"Inbound","sourceAddressPrefix":"*","destinationPortRange":"22"}}`)),
		"Azure, door for the office":  azureStored("Microsoft.Network/networkSecurityGroups/securityRules/write", "Success", requestBody(`{"properties":{"access":"Allow","direction":"Inbound","sourceAddressPrefix":"198.51.100.0/24","destinationPortRange":"22"}}`)),
		"Azure, private storage":      azureStored("Microsoft.Storage/storageAccounts/blobServices/containers/write", "Success", requestBody(`{"properties":{"publicAccess":"None"}}`)),
		"Azure, keys listed":          azureStored("Microsoft.Storage/storageAccounts/listKeys/action", "Success", ""),
		"Azure, service health":       strings.Replace(azureListed("Microsoft.ServiceHealth/incident/action", "Active", ""), "Administrative", "ServiceHealth", 1),
		"Azure, policy":               strings.Replace(azureStored("Microsoft.Authorization/policies/audit/action", "Success", ""), "Administrative", "Policy", 1),
		"Google, refused":             google("cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/p", `,"status":{"code":7,"message":"PERMISSION_DENIED"}`+delta(grant("ADD", "roles/owner", "user:eve@example.net"))),
		"Google, owner removed":       google("cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/p", `,"status":{}`+delta(grant("REMOVE", "roles/owner", "user:eve@example.net"))),
		"Google, old rights listed":   google("storage.googleapis.com", "storage.setIamPermissions", "projects/_/buckets/b", `,"request":{"policy":{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}}`+delta(grant("ADD", "roles/storage.objectViewer", "user:a@example.com"))),
		"Google, viewer":              google("cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/p", delta(grant("ADD", "roles/viewer", "user:a@example.com"))),
		"Google, rights of a topic":   google("pubsub.googleapis.com", "google.pubsub.v1.Publisher.SetIamPolicy", "projects/p/topics/t", ""),
		"Google, one machine":         google("compute.googleapis.com", "beta.compute.instances.insert", "projects/p/zones/z/instances/i", `,"request":{"machineType":"zones/z/machineTypes/e2-small"}`),
		"Google, web port":            google("compute.googleapis.com", "v1.compute.firewalls.insert", "projects/p/global/firewalls/f", `,"request":{"sourceRanges":["0.0.0.0/0"],"alloweds":[{"IPProtocol":"tcp","ports":["80","443"]}]}`),
		"Google, outgoing rule":       google("compute.googleapis.com", "v1.compute.firewalls.insert", "projects/p/global/firewalls/f", `,"request":{"direction":"EGRESS","sourceRanges":["0.0.0.0/0"],"alloweds":[{"IPProtocol":"all"}]}`),
		"Google, sink made":           google("logging.googleapis.com", "google.logging.v2.ConfigServiceV2.CreateSink", "projects/p", ""),
		"Google, objects read":        strings.Replace(google("storage.googleapis.com", "storage.objects.get", "projects/_/buckets/b/objects/o", ""), "%2Factivity", "%2Fdata_access", 1),
		"Google, work began":          strings.Replace(google("logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink", "projects/p/sinks/s", ""), `"insertId"`, `"operation":{"id":"o","first":true},"insertId"`, 1),
		"Entra, ordinary role":        `{"time":"2027-01-01T00:00:00Z","resourceId":"/tenants/t","operationName":"Add member to role","category":"AuditLogs","properties":{"result":"success","initiatedBy":{"user":{"userPrincipalName":"ana@example.com"}},"targetResources":[{"userPrincipalName":"ben@example.com","modifiedProperties":[{"displayName":"Role.DisplayName","newValue":"\"Reports Reader\""}]}]}}`,
		"Entra, administrator denied": `{"time":"2027-01-01T00:00:00Z","resourceId":"/tenants/t","operationName":"Add member to role","category":"AuditLogs","properties":{"result":"failure","initiatedBy":{"user":{"userPrincipalName":"ana@example.com"}},"targetResources":[{"userPrincipalName":"ben@example.com","modifiedProperties":[{"displayName":"Role.DisplayName","newValue":"\"Global Administrator\""}]}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := loudLines(t, line, line, line); len(got) != 0 {
				t.Errorf("got %v", got)
			}
		})
	}
}

func TestProviderRecordsSayWhoWhatWhere(t *testing.T) {
	for name, c := range map[string]struct {
		line string
		want map[string]any
	}{
		"Azure stored": {azureStored("Microsoft.Compute/virtualMachines/delete", "Success", ""), map[string]any{"user": "ana@example.com", "change_type": "Microsoft.Compute/virtualMachines/delete", "resource": "/SUBSCRIPTIONS/S/RESOURCEGROUPS/G/PROVIDERS/X/Y", "provider": "azure", "result": "Success", "region": "global"}},
		"Azure listed": {azureListed("Microsoft.Compute/virtualMachines/delete", "Failed", `,"properties":{"statusCode":"Forbidden"}`), map[string]any{"user": "ana@example.com", "error_code": "Forbidden", "result": "Failed"}},
		"Google":       {google("compute.googleapis.com", "v1.compute.instances.delete", "projects/p/zones/z/instances/i", ""), map[string]any{"user": "ana@example.com", "change_type": "compute.instances.delete", "resource": "projects/p/zones/z/instances/i", "provider": "gcp", "region": "europe-west1", "service": "compute.googleapis.com"}},
		"Google no":    {google("iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey", "projects/-/serviceAccounts/1", `,"status":{"code":7}`), map[string]any{"error_code": "PERMISSION_DENIED"}},
	} {
		event := readLines(t, c.line)[0]
		c.want["audit_record"] = true
		for key, want := range c.want {
			if event.Details[key] != want {
				t.Errorf("%s: %s is %v, want %v", name, key, event.Details[key], want)
			}
		}
		if event.SourceIP != "203.0.113.9" {
			t.Errorf("%s: address %q", name, event.SourceIP)
		}
		if _, no := c.want["error_code"]; no != (event.Type == "audit_log") {
			t.Errorf("%s: type %s", name, event.Type)
		}
		if strings.Contains(fmt.Sprint(event.Details), "Owner") {
			t.Errorf("%s: the role of the caller looks like a role that was given", name)
		}
	}
	// An address inside Google has no number.
	if event := readLines(t, strings.Replace(google("x.googleapis.com", "x.delete", "r", ""), "203.0.113.9", "private", 1))[0]; event.SourceIP != "" {
		t.Errorf("address %q", event.SourceIP)
	}
}

func TestProviderSignIns(t *testing.T) {
	entra := func(user string, code int) string {
		return fmt.Sprintf(`{"records":[{"time":"2027-01-01T00:00:00Z","resourceId":"/tenants/t/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"SignInLogs","callerIpAddress":"198.51.100.20","properties":{"userPrincipalName":%q,"ipAddress":"198.51.100.20","status":{"errorCode":%d},"location":{"countryOrRegion":"NL"}}}]}`, user, code)
	}
	workspace := func(method string) string {
		return strings.Replace(google("login.googleapis.com", "google.login.LoginService."+method, "organizations/1", ""), "%2Factivity", "%2Fdata_access", 1)
	}
	for line, want := range map[string]string{
		entra("ana@example.com", 0): "auth_success", entra("ana@example.com", 50126): "auth_failure", entra("ana@example.com", 50074): "audit_log",
		workspace("loginSuccess"): "auth_success", workspace("loginFailure"): "auth_failure", workspace("loginVerification"): "audit_log",
	} {
		event := readLines(t, line)[0]
		if event.Type != want || !event.ObservationOnly || event.Details["username"] != "ana@example.com" || event.SourceIP == "" {
			t.Errorf("%s: %s %v", line, event.Type, event.Details)
		}
	}
	// One address, one password, many people.
	var spray []string
	for i := range 40 {
		spray = append(spray, entra(fmt.Sprintf("user%d@example.com", i), 50126))
	}
	found := false
	for _, a := range alertsOf(t, readLines(t, spray...)) {
		found = found || a.Module == "auth_fortress" && a.Severity >= core.SeverityHigh
	}
	if !found {
		t.Error("passwords tried for 40 people were not reported")
	}
}

// Forms from https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html and
// https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format-syntax.html
func guardDuty(id string, severity float64, more string) string {
	return fmt.Sprintf(`{"schemaVersion":"2.0","accountId":"111122223333","region":"eu-west-1","id":%q,"arn":"arn:aws:guardduty:eu-west-1:111122223333:detector/d/finding/%s","type":"UnauthorizedAccess:EC2/SSHBruteForce","resource":{"resourceType":"Instance","instanceDetails":{"instanceId":"i-0abc"}},"service":{"serviceName":"guardduty","action":{"actionType":"NETWORK_CONNECTION","networkConnectionAction":{"remoteIpDetails":{"ipAddressV4":"203.0.113.9"}}},"archived":false,"count":1%s},"severity":%g,"title":"SSH brute force against i-0abc","description":"d"}`, id, id, more, severity)
}

func securityHub(id, label, more string) string {
	return `{"SchemaVersion":"2018-10-08","Id":"` + id + `","ProductArn":"arn:aws:securityhub:eu-west-1::product/aws/inspector","ProductName":"Inspector","GeneratorId":"g","AwsAccountId":"111122223333","Title":"A program with a known hole","Description":"d","Severity":{"Label":"` + label + `"},"Resources":[{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:eu-west-1:111122223333:instance/i-0abc"}],"RecordState":"ACTIVE","Workflow":{"Status":"NEW"}` + more + `}`
}

func TestFindingsOfAmazon(t *testing.T) {
	envelope := func(source, kind, detail string) string {
		return `{"version":"0","id":"e","detail-type":"` + kind + `","source":"` + source + `","account":"111122223333","time":"2027-01-01T00:00:00Z","region":"eu-west-1","resources":[],"detail":` + detail + `}`
	}
	for name, c := range map[string]struct{ line, want string }{
		"critical": {guardDuty("1", 9.5, ""), "CRITICAL"}, "high": {guardDuty("1", 8, ""), "HIGH"}, "medium": {guardDuty("1", 4, ""), "MEDIUM"}, "almost high": {guardDuty("1", 6.9, ""), "MEDIUM"},
		"low": {guardDuty("1", 2, ""), ""}, "closed there": {strings.Replace(guardDuty("1", 8, ""), `"archived":false`, `"archived":true`, 1), ""},
		"sample":                 {guardDuty("1", 8, `,"additionalInfo":{"value":"{\"sample\":true}","type":"default"}`), ""},
		"through EventBridge":    {envelope("aws.guardduty", "GuardDuty Finding", guardDuty("1", 8, "")), "HIGH"},
		"answer of the API":      {`{"findings":[` + guardDuty("1", 8, "") + `]}`, "HIGH"},
		"other sender":           {envelope("my.app", "GuardDuty Finding", guardDuty("1", 8, "")), ""},
		"Security Hub":           {securityHub("a", "HIGH", ""), "HIGH"},
		"Security Hub, list":     {`{"Findings":[` + securityHub("a", "CRITICAL", "") + `]}`, "CRITICAL"},
		"Security Hub, event":    {envelope("aws.securityhub", "Security Hub Findings - Imported", `{"findings":[`+securityHub("a", "MEDIUM", "")+`]}`), "MEDIUM"},
		"Security Hub, passed":   {securityHub("a", "HIGH", `,"Compliance":{"Status":"PASSED"}`), ""},
		"Security Hub, hidden":   {strings.Replace(securityHub("a", "HIGH", ""), `"NEW"`, `"SUPPRESSED"`, 1), ""},
		"Security Hub, over":     {strings.Replace(securityHub("a", "HIGH", ""), `"ACTIVE"`, `"ARCHIVED"`, 1), ""},
		"Security Hub, harmless": {securityHub("a", "INFORMATIONAL", ""), ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := ""
			for _, a := range alertsOf(t, readLines(t, c.line)) {
				if a.Type != "external_finding_match" {
					continue
				}
				got = a.Severity.String()
				if !strings.Contains(a.Description, "not checked by 1-SEC") || !strings.Contains(a.Description, "i-0abc") || !strings.Contains(a.Description, "Reported by ") {
					t.Errorf("text %q", a.Description)
				}
			}
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestOneFindingOneAlert(t *testing.T) {
	count := func(lines ...string) (n int) {
		for _, a := range alertsOf(t, readLines(t, lines...)) {
			if a.Type == "external_finding_match" {
				n++
			}
		}
		return n
	}
	again := strings.Replace(guardDuty("1", 8, ""), "203.0.113.9", "203.0.113.77", 1)
	if n := count(guardDuty("1", 8, ""), again, guardDuty("1", 8, "")); n != 1 {
		t.Errorf("%d alerts for one finding", n)
	}
	if n := count(guardDuty("1", 5, ""), guardDuty("1", 8, "")); n != 2 {
		t.Errorf("%d alerts for a finding that got worse", n)
	}
	// One setting that is wrong on many machines is one job.
	failed := `,"Compliance":{"Status":"FAILED"}`
	var many []string
	for i := range 50 {
		many = append(many, strings.Replace(securityHub(fmt.Sprint(i), "HIGH", failed), "i-0abc", fmt.Sprint("i-", i), 1))
	}
	if n := count(many...); n != 1 {
		t.Errorf("%d alerts for one setting", n)
	}
}

func TestRightsThatTheLogDoesNotName(t *testing.T) {
	const assign = "Microsoft.Authorization/roleAssignments/write"
	at := func(line, scope string) string {
		line = strings.Replace(line, "/SUBSCRIPTIONS/S/RESOURCEGROUPS/G/PROVIDERS/X/Y", scope, 1)
		return strings.Replace(line, "/subscriptions/s/resourceGroups/g/providers/x/y", scope, 1)
	}
	const one = "/providers/Microsoft.Authorization/roleAssignments/1"
	policy := func(resource, more string) string {
		return google("cloudresourcemanager.googleapis.com", "SetIamPolicy", resource, more)
	}
	for name, line := range map[string]string{
		"subscription":          at(azureStored(assign, "Success", ""), "/subscriptions/s"+one),
		"subscription, API":     at(azureListed(assign, "Succeeded", ""), "/subscriptions/s"+one),
		"resource group":        at(azureStored(assign, "Success", ""), "/subscriptions/s/resourceGroups/g"+one),
		"management group":      at(azureListed(assign, "Succeeded", ""), "/providers/Microsoft.Management/managementGroups/m"+one),
		"unreadable contents":   at(azureStored(assign, "Success", `,"properties":{"requestbody":"{cut off"}`), "/subscriptions/s"+one),
		"project":               policy("projects/p", ""),
		"folder":                policy("folders/1", ""),
		"organization":          policy("organizations/1", ""),
		"only the whole policy": policy("projects/p", `,"request":{"policy":{"bindings":[{"role":"roles/owner","members":["user:old@example.com"]}]}}`),
	} {
		if got := strings.Join(loudLines(t, line, line), ","); got != "MEDIUM cloud_rights_unknown" {
			t.Errorf("%s: %q", name, got)
		}
	}
	viewer := delta(grant("ADD", "roles/viewer", "user:a@example.com"))
	reader := requestBody(`{"Properties":{"RoleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"}}`)
	for name, line := range map[string]string{
		"refused":               at(azureStored(assign, "Failure", ""), "/subscriptions/s"+one),
		"begun":                 at(azureStored(assign, "Start", ""), "/subscriptions/s"+one),
		"reader":                at(azureStored(assign, "Success", reader), "/subscriptions/s"+one),
		"reader, API":           at(azureListed(assign, "Succeeded", reader), "/subscriptions/s"+one),
		"taken away":            at(azureStored("Microsoft.Authorization/roleAssignments/delete", "Success", ""), "/subscriptions/s"+one),
		"lock":                  at(azureStored("Microsoft.Authorization/locks/write", "Success", ""), "/subscriptions/s/providers/Microsoft.Authorization/locks/1"),
		"viewer of a project":   policy("projects/p", viewer),
		"removed":               policy("projects/p", delta(grant("REMOVE", "roles/owner", "user:a@example.com"))),
		"refused in Google":     policy("projects/p", `,"status":{"code":7}`),
		"one bucket":            google("storage.googleapis.com", "storage.setIamPermissions", "projects/_/buckets/b", ""),
		"one service account":   google("iam.googleapis.com", "google.iam.admin.v1.SetIAMPolicy", "projects/p/serviceAccounts/1", ""),
		"rights only looked at": google("cloudresourcemanager.googleapis.com", "GetIamPolicy", "projects/p", ""),
	} {
		if got := loudLines(t, line, line); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A long list must not hide the open address or port at its end.
func TestLongFirewallListsAreReadToTheEnd(t *testing.T) {
	var addresses, ports []string
	for i := range 40 {
		addresses = append(addresses, fmt.Sprintf(`"198.51.100.%d/32"`, i))
		ports = append(ports, fmt.Sprintf(`"%d"`, 8000+i))
	}
	from, to := strings.Join(addresses, ",")+`,"0.0.0.0/0"`, strings.Join(ports, ",")+`,"5432"`
	for name, line := range map[string]string{
		"Google": google("compute.googleapis.com", "v1.compute.firewalls.insert", "projects/p/global/firewalls/f", `,"request":{"sourceRanges":[`+from+`],"alloweds":[{"IPProtocol":"tcp","ports":[`+to+`]}]}`),
		"Azure": azureStored("Microsoft.Network/networkSecurityGroups/securityRules/write", "Success",
			requestBody(`{"properties":{"access":"Allow","direction":"Inbound","sourceAddressPrefixes":[`+from+`],"destinationPortRanges":[`+to+`]}}`)),
	} {
		if got := strings.Join(loudLines(t, line), ","); got != "CRITICAL open_security_group" {
			t.Errorf("%s: %q", name, got)
		}
	}
}
