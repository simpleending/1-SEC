package collect

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	assignRole   = "Microsoft.Authorization/roleAssignments/write"
	writeRule    = "Microsoft.Network/networkSecurityGroups/securityRules/write"
	writeGroup   = "Microsoft.Network/networkSecurityGroups/write"
	writeStorage = "Microsoft.Storage/storageAccounts/blobServices/containers/write"
	ownerRole    = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	readerRole   = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
)

// azureCall gives the records of one operation as Azure writes them: the request
// stands in the first one. Microsoft's own alert rule reads it there:
// https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-alert
type azureCall struct{ operation, resource, number, body string }

func (a azureCall) record(status string) string {
	more := `,"properties":{"statusCode":"Created","responseBody":"{}"}`
	if strings.HasPrefix(status, "Start") {
		more = requestBody(a.body)
	}
	line := azureStored(a.operation, status, more)
	if strings.HasSuffix(status, "ed") {
		line = azureListed(a.operation, status, more+`,"correlationId":"c"`)
	}
	if a.operation == assignRole && a.resource == "" {
		a.resource = "/subscriptions/s/providers/Microsoft.Authorization/roleAssignments/1"
	}
	if a.resource != "" {
		line = strings.Replace(line, "/SUBSCRIPTIONS/S/RESOURCEGROUPS/G/PROVIDERS/X/Y", a.resource, 1)
		line = strings.Replace(line, "/subscriptions/s/resourceGroups/g/providers/x/y", a.resource, 1)
	}
	if a.number != "" {
		line = strings.Replace(line, `"correlationId":"c"`, `"correlationId":"`+a.number+`"`, 1)
	}
	return line
}

func (a azureCall) records(statuses ...string) (lines []string) {
	for _, status := range statuses {
		lines = append(lines, a.record(status))
	}
	return lines
}

func roleBody(role string) string {
	return `{"Id":"1","Properties":{"PrincipalId":"q","PrincipalType":"User","RoleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/` + role + `","Scope":"/subscriptions/s"}}`
}

func ruleBody(address, port string) string {
	return fmt.Sprintf(`{"properties":{"access":"Allow","direction":"Inbound","protocol":"Tcp","sourceAddressPrefix":%q,"destinationPortRange":%q}}`, address, port)
}

func TestAzureRequestsStandInTheFirstRecord(t *testing.T) {
	stored, listed := []string{"Start", "Success"}, []string{"Started", "Succeeded"}
	owner := azureCall{operation: assignRole, body: roleBody(ownerRole)}
	second := azureCall{operation: assignRole, resource: "/subscriptions/s/providers/Microsoft.Authorization/roleAssignments/2", body: roleBody(readerRole)}
	ssh := azureCall{operation: writeRule, body: ruleBody("*", "22")}
	group := func(rules ...string) azureCall {
		return azureCall{operation: writeGroup, body: `{"location":"westeurope","properties":{"securityRules":[` + strings.Join(rules, ",") + `]}}`}
	}
	many := slices.Repeat([]string{`{"name":"x",` + ruleBody("10.0.0.0/8", "443")[1:]}, 900)
	public := azureCall{operation: writeStorage, body: `{"properties":{"publicAccess":"Container"}}`}
	for name, c := range map[string]struct {
		lines []string
		want  string
	}{
		"owner":                          {owner.records(stored...), "HIGH cloud_admin_granted"},
		"owner, API":                     {owner.records(listed...), "HIGH cloud_admin_granted"},
		"owner, accepted between":        {owner.records("Start", "Accept", "Success"), "HIGH cloud_admin_granted"},
		"owner beside a reader":          {[]string{owner.record("Start"), second.record("Start"), second.record("Success"), owner.record("Success")}, "HIGH cloud_admin_granted"},
		"owner, reader first":            {[]string{second.record("Start"), owner.record("Start"), second.record("Success"), owner.record("Success")}, "HIGH cloud_admin_granted"},
		"owner, sent again":              {owner.records("Start", "Start", "Success"), "HIGH cloud_admin_granted"},
		"user access administrator":      {azureCall{operation: assignRole, body: roleBody("18d7d88d-d35e-4fb5-a5c3-7773c20a72d9")}.records(stored...), "HIGH cloud_admin_granted"},
		"SSH for all":                    {ssh.records("Start", "Accept", "Success"), "CRITICAL open_security_group"},
		"SSH for all, API":               {ssh.records(listed...), "CRITICAL open_security_group"},
		"rule inside a long group":       {group(append(many, `{"name":"y",`+ruleBody("0.0.0.0/0", "3389")[1:])...).records(stored...), "CRITICAL open_security_group"},
		"public files":                   {public.records(stored...), "CRITICAL public_bucket"},
		"public files, API":              {public.records(listed...), "CRITICAL public_bucket"},
		"refused, then done":             {append(azureCall{operation: assignRole, body: roleBody(readerRole)}.records("Start", "Failure"), owner.records(stored...)...), "HIGH cloud_admin_granted"},
		"number of another call":         {append(ssh.records("Start"), azureCall{operation: writeRule, number: "d", body: ruleBody("10.0.0.0/8", "22")}.records(stored...)...), ""},
		"begun":                          {owner.records("Start"), ""},
		"begun and refused":              {owner.records("Start", "Failure"), ""},
		"begun and refused, API":         {ssh.records("Started", "Failed"), ""},
		"accepted only":                  {ssh.records("Start", "Accept"), ""},
		"reader":                         {azureCall{operation: assignRole, body: roleBody(readerRole)}.records(stored...), ""},
		"SSH from inside":                {azureCall{operation: writeRule, body: ruleBody("10.0.0.0/8", "22")}.records(stored...), ""},
		"SSH from one address":           {azureCall{operation: writeRule, body: ruleBody("198.51.100.7/32", "22")}.records(listed...), ""},
		"SSH denied for all":             {azureCall{operation: writeRule, body: strings.Replace(ruleBody("*", "22"), "Allow", "Deny", 1)}.records(stored...), ""},
		"SSH going out":                  {azureCall{operation: writeRule, body: strings.Replace(ruleBody("*", "22"), "Inbound", "Outbound", 1)}.records(stored...), ""},
		"group without rules":            {group().records(stored...), ""},
		"private files":                  {azureCall{operation: writeStorage, body: `{"properties":{"publicAccess":"None"}}`}.records(stored...), ""},
		"private files, API":             {azureCall{operation: writeStorage, body: `{"properties":{}}`}.records(listed...), ""},
		"new disk":                       {azureCall{operation: "Microsoft.Compute/disks/write", body: `{"location":"x"}`}.records(stored...), ""},
		"deleted rule":                   {azureCall{operation: "Microsoft.Network/networkSecurityGroups/securityRules/delete", body: ""}.records(stored...), ""},
		"two calls under one number":     {[]string{owner.record("Start"), azureCall{operation: assignRole, body: roleBody(readerRole)}.record("Start"), owner.record("Success"), owner.record("Success")}, "MEDIUM cloud_rights_unknown"},
		"two rules under one number":     {[]string{ssh.record("Start"), azureCall{operation: writeRule, body: ruleBody("10.0.0.0/8", "22")}.record("Start"), ssh.record("Success"), ssh.record("Success")}, "MEDIUM cloud_contents_unknown"},
		"two containers, one unreadable": {[]string{public.record("Start"), azureStored(writeStorage, "Start", `,"properties":{"requestbody":"{cut"}`), public.record("Success")}, "MEDIUM cloud_contents_unknown"},
	} {
		if got := strings.Join(loudLines(t, c.lines...), ","); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Without the first record nobody knows what was opened. That is said once, and quietly.
func TestAzureRequestsThatAreMissing(t *testing.T) {
	for name, c := range map[string]azureCall{"rule": {operation: writeRule}, "group": {operation: writeGroup}, "files": {operation: writeStorage}} {
		var got []string
		for _, a := range alertsOf(t, readLines(t, c.record("Success"), c.record("Success"))) {
			if a.Module == "cloud_posture" {
				got = append(got, a.Severity.String()+" "+a.Type)
			}
		}
		if strings.Join(got, ",") != "LOW cloud_contents_unknown" {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestRememberedAzureRequestsAreBounded(t *testing.T) {
	var q azureRequests
	for i := range 3 * maxAzureOpen {
		q.began(fmt.Sprint(i), "{}")
	}
	if q.kept.Len() != maxAzureOpen || q.bytes != 2*maxAzureOpen {
		t.Errorf("%d requests, %d bytes", q.kept.Len(), q.bytes)
	}
	if body, _ := q.ended("0"); body != "" {
		t.Error("the oldest is still there")
	}
	big := strings.Repeat("x", maxAzureRequest)
	for i := range 200 {
		q.began(fmt.Sprint("big", i), big)
	}
	if q.bytes > maxAzureBytes || q.kept.Len() == 0 {
		t.Errorf("%d requests, %d bytes", q.kept.Len(), q.bytes)
	}
	for _, key := range q.kept.Keys() {
		q.ended(key)
	}
	if q.bytes != 0 {
		t.Errorf("%d bytes are left of nothing", q.bytes)
	}
	// An old one proves nothing about a new call with the same number.
	q.began("old", `{"a":1}`)
	old, _ := q.kept.Get("old")
	old.at = time.Now().Add(-25 * time.Hour)
	if body, unclear := q.ended("old"); body != "" || unclear || q.bytes != 0 {
		t.Errorf("old: %q %v %d", body, unclear, q.bytes)
	}
	q.began("old", `{"a":1}`)
	old, _ = q.kept.Get("old")
	old.at = time.Now().Add(-25 * time.Hour)
	q.began("old", `{"a":2}`)
	if body, unclear := q.ended("old"); body != `{"a":2}` || unclear {
		t.Errorf("new after old: %q %v", body, unclear)
	}
}

// What the first record held belongs to the change, in full or not at all.
func TestAzureChangeHoldsItsRequest(t *testing.T) {
	call := azureCall{operation: writeRule, body: ruleBody("*", "22")}
	events := readLines(t, call.records("Start", "Success")...)
	if events[0].Type != "audit_log" || events[0].Details["request"] != nil {
		t.Errorf("first record: %s %v", events[0].Type, events[0].Details)
	}
	request, _ := json.Marshal(events[1].Details["request"])
	if events[1].Type != "config_change" || !strings.Contains(string(request), `"sourceAddressPrefix":"*"`) || events[1].Details["request_recorded"] != nil {
		t.Errorf("last record: %s %v", events[1].Type, events[1].Details)
	}
	call.body = strings.Replace(call.body, `{"properties"`, `{"tags":{"a":"`+strings.Repeat("x", 2*maxCloudRequest)+`"},"properties"`, 1)
	event := readLines(t, call.records("Start", "Success")...)[1]
	if event.Details["request"] != nil || event.Details["ingress_cidr"] != "0.0.0.0/0" {
		t.Errorf("long request: %v", event.Details)
	}
	call = azureCall{operation: assignRole, body: strings.Replace(roleBody(ownerRole), `{"Id"`, `{"x":"`+strings.Repeat("x", 2*maxCloudRequest)+`","Id"`, 1)}
	if event := readLines(t, call.records("Start", "Success")...)[1]; event.Details["request_recorded"] != false {
		t.Errorf("long role request: %v", event.Details["request_recorded"])
	}
}
