package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func TestNameKind(t *testing.T) {
	for field, want := range map[string]string{
		"actor": "user", "account": "user", "username": "user", "Created_By": "user", "target_user": "user", "upn": "user", "mailbox": "user", "subjects": "user",
		"caller_computer": "host", "host_id": "host", "client_hostname": "host", "sender_domain": "host", "device_id": "host",
		"account_id": "account", "scope_id": "account", "api_key_id": "account", "name_id": "user", "from": "user", "group_name": "resource", "task_name": "resource", "sensor_id": "host", "cluster_name": "resource", "share": "resource", "vm_name": "resource", "agent_id": "resource",
		"user_agent": "", "user_type": "", "host_count": "", "reported_by": "", "threat_group": "", "message_from": "", "process_name": "", "path": "", "command_line": "", "severity": "", "": "",
	} {
		if got := NameKind(field); got != want {
			t.Errorf("%s: %q, want %q", field, got, want)
		}
	}
}

func TestAlertNotesTheNamesInItsText(t *testing.T) {
	event := NewSecurityEvent("collector", "account_change", SeverityInfo, "")
	event.Details = map[string]any{
		"actor": `CORP\KimLarsen`, "account": "erikf", "caller_computer": "RECEPTIONPC", "owner": "not in the text",
		"sender": `"Joan Berg" <joan@corp.example>`, "signer": "CN=Ada Holm,O=Example", "members": []any{"zoe", 7, "x"},
		"resource": "billing-database-of-the-northern-office", "path": "/srv/secret", "target": "/srv/secret",
	}
	derived := NewDerivedEvent(event, "test", "account_change", SeverityLow, "")
	alert := NewAlert(derived.WithNames("user", "remembered"), "Account changed by kimlarsen",
		`"erikf" (from RECEPTIONPC), Joan Berg, Ada Holm, zoe, /srv/secret, remembered, billing-database-of-...`)
	var kept *Alert
	pipeline := NewAlertPipeline(zerolog.Nop(), 5)
	pipeline.AddHandler(func(a *Alert) { kept = a })
	pipeline.Process(alert)
	if kept == nil {
		t.Fatal("no alert")
	}
	data, err := kept.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	stored, _, err := decodeStoredAlert(data) // as after a restart
	if err != nil {
		t.Fatal(err)
	}
	for where, names := range map[string]map[string]string{"new": kept.Names(), "stored": stored.Names()} {
		for name, kind := range map[string]string{"kimlarsen": "user", "erikf": "user", "receptionpc": "host", "joan berg": "user", "ada holm": "user", "zoe": "user", "remembered": "user", "billing-database-of-": "resource"} {
			if names[name] != kind {
				t.Errorf("%s: %q is %q, want %q in %v", where, name, names[name], kind, names)
			}
		}
		for _, name := range []string{"not in the text", "/srv/secret", "srv"} {
			if names[name] != "" {
				t.Errorf("%s: %q was noted", where, name)
			}
		}
	}
	if derived.WithNames("user", "other"); len(derived.names) != len(eventNames(event)) {
		t.Error("WithNames changed the event that it was given")
	}
}

func TestNoNamesAreNotedWithoutAny(t *testing.T) {
	alert := NewAlert(NewSecurityEvent("collector", "x", SeverityInfo, ""), "Port scan", "20 ports")
	NewAlertPipeline(zerolog.Nop(), 5).Process(alert)
	if alert.noted.NamesInText != nil || len(alert.Names()) != 0 || alert.NamesMissing() {
		t.Error("an empty list was added")
	}
}

// Receivers get the alert, not our list of the names in it.
func TestListOfNamesIsNeverSent(t *testing.T) {
	event := NewSecurityEvent("collector", "cloud_change", SeverityHigh, "")
	event.Details = map[string]any{"user": "kimlarsen", "host_id": "RECEPTIONPC", "resource": "billing|db=1", "namespace": "shop"}
	alert := NewAlert(event, "Changed by kimlarsen", "billing|db=1 on RECEPTIONPC")
	NewAlertPipeline(zerolog.Nop(), 5).Process(alert)
	if stored, err := alert.Marshal(); err != nil || !strings.Contains(string(stored), `"names_in_text":{`) {
		t.Fatalf("the list is not in the store: %s %v", stored, err)
	}

	sent := map[string]string{}
	add := func(name string, v any) {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(name, err)
		}
		sent[name] = string(data)
	}
	add("API and files", alert)
	for _, name := range ValidTemplateNames() {
		add("template "+name, GetNotificationTemplate(name).Format(alert, ResponseRule{}))
	}
	add("webhook", webhookMessage("https://soc.example.com/x", alert))
	var payload map[string]any
	_ = json.Unmarshal([]byte(sent["API and files"]), &payload)
	for _, format := range []string{"cef", "leef", "json"} {
		record, err := syslogRecord(payload, format, maxSyslogRecord)
		if err != nil {
			t.Fatal(err)
		}
		sent["syslog "+format] = record
	}
	for _, kind := range []string{"splunk_hec", "elasticsearch"} {
		_, _, body, err := (&httpOutput{kind: kind, url: "https://soc.example.com"}).request(payload)
		if err != nil {
			t.Fatal(err)
		}
		sent[kind] = string(body)
	}
	for name, text := range sent {
		if strings.Contains(text, "names_in_text") || strings.Contains(text, "NamesInText") || strings.Contains(text, "namesInText") {
			t.Errorf("%s holds the list: %s", name, text)
		}
	}
	for format, want := range map[string]string{"syslog cef": `cs2Label=resource cs2=resource\=billing|db\=1 namespace\=shop msg=`, "syslog leef": "\tresource=resource=billing|db=1 namespace=shop\t", "syslog json": `"resource":"resource=billing|db=1 namespace=shop"`} {
		if !strings.Contains(sent[format], want) {
			t.Errorf("%s lacks the resource: %q", format, sent[format])
		}
	}
}

func signInWith(members int) *SecurityEvent {
	list := make([]any, members)
	for i := range list {
		list[i] = fmt.Sprintf(`CORP\member-%d@corp.example`, i)
	}
	event := NewSecurityEvent("collector", "auth_failure", SeverityInfo, "")
	event.Details = map[string]any{"username": "ana@corp.example", "user_id": "u-77", "hostname": "srv-01.corp.example", "reason": "wrong password", "method": "password",
		"logon_type": "3", "tenant_id": "corp", "app": "mail", "country": "US", "port": 22, "session_id": "s1", "status": "failed", "path": "/login", "service": "sshd", "members": list}
	return event
}

func processed(event *SecurityEvent, text string) *Alert {
	a := NewAlert(NewDerivedEvent(event, "test", "brute_force", SeverityHigh, ""), "Brute Force", text)
	NewAlertPipeline(zerolog.Nop(), 5).Process(a)
	return a
}

func TestEventsWithVeryManyOrLongNames(t *testing.T) {
	long := "kim " + strings.Repeat("larsen-brandt ", 50) + "oslo"
	fields := signInWith(0)
	for i := range 2 * mostNameFields {
		fields.Details[fmt.Sprint("x", i)] = "y"
	}
	withLong := signInWith(0)
	withLong.Details["username"] = long
	list := signInWith(0)
	list.Details["subject_alt_name"] = strings.Repeat("www.shop.example, ", 60) + "last.shop.example"
	for name, tc := range map[string]struct {
		event   *SecurityEvent
		text    string
		found   string
		missing bool
	}{
		"the last of many":      {signInWith(300), "Wrong password for member-299 on srv-01", "member-299", false},
		"more than the limit":   {signInWith(mostNames), "Wrong password for member-1", "", true},
		"more fields":           {fields, "Wrong password", "", true},
		"too long and shown":    {withLong, "Wrong password for " + long, "", true},
		"too long and cut":      {withLong, "Wrong password for " + long[:100] + "...", "", true},
		"too long, not shown":   {withLong, "Wrong password on srv-01", "", true}, // the metadata shows it
		"a long list in a text": {list, "Certificate for last.shop.example", "last.shop.example", false},
	} {
		a := processed(tc.event, tc.text)
		if name == "too long, not shown" {
			a.Metadata["username"] = long
			a.noteNames()
		}
		data, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		stored, _, err := decodeStoredAlert(data)
		if err != nil {
			t.Fatal(err)
		}
		if a.NamesMissing() != tc.missing || stored.NamesMissing() != tc.missing {
			t.Errorf("%s: missing %v, stored %v", name, a.NamesMissing(), stored.NamesMissing())
		}
		if tc.found != "" && stored.Names()[tc.found] == "" {
			t.Errorf("%s: %q is not in %v", name, tc.found, stored.Names())
		}
	}
}

// The work for one alert has a limit, and the patterns for a field run once.
func TestWorkForNamesHasALimit(t *testing.T) {
	work := func(members int) float64 {
		event := signInWith(members)
		return testing.AllocsPerRun(3, func() { processed(event, "Wrong password for ana") })
	}
	if most, far := work(mostNames), work(20*mostNames); far > most*1.1 {
		t.Errorf("%.0f allocations at the limit, %.0f far beyond it", most, far)
	}
	knownFields.Purge()
	processed(signInWith(0), "x")
	if !knownFields.Contains("username") {
		t.Error("the kind of a field is not remembered")
	}
	for i := range 10_000 {
		NameKind(fmt.Sprint("invented_", i))
	}
	NameKind(strings.Repeat("x", 1000))
	if n := knownFields.Len(); n > 4096 || knownFields.Contains(strings.Repeat("x", 1000)) {
		t.Errorf("%d fields are remembered", n)
	}
}

// A search is left out only for names that are not in the text.
func TestFirstWordFindsWhatTheSearchFinds(t *testing.T) {
	text := "anna-lena on srv_01.corp (ünal-long-first-name-here) billing-database-of-... x"
	begins := wordBegins(text)
	for _, name := range []string{"anna-lena", "srv_01.corp", "corp", "ünal-long-first-name-here", "billing-database-of-the-north", "x"} {
		if !begins[firstWord(name)] {
			t.Errorf("%s is not searched for", name)
		}
	}
	if begins[firstWord("lenas")] {
		t.Error("lenas is no word of the text")
	}
}

func BenchmarkAlertWithNames(b *testing.B) {
	for _, members := range []int{0, 100, 20_000} {
		b.Run(fmt.Sprint(members), func(b *testing.B) {
			event, pipeline := signInWith(members), NewAlertPipeline(zerolog.Nop(), 1000)
			for b.Loop() {
				derived := NewDerivedEvent(event, "auth_fortress", "brute_force", SeverityHigh, "")
				pipeline.Process(NewAlert(derived, "Brute Force", `Ten wrong passwords for "ana@corp.example" on srv-01.corp.example from 203.0.113.9.`))
			}
		})
	}
}
