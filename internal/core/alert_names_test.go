package core

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func TestNameKind(t *testing.T) {
	for field, want := range map[string]string{
		"actor": "user", "account": "user", "username": "user", "Created_By": "user", "target_user": "user", "upn": "user", "mailbox": "user", "subjects": "user",
		"caller_computer": "host", "host_id": "host", "client_hostname": "host", "sender_domain": "host", "device_id": "host",
		"account_id": "account", "cluster_name": "resource", "share": "resource", "vm_name": "resource", "agent_id": "resource",
		"user_agent": "", "user_type": "", "host_count": "", "reported_by": "", "process_name": "", "path": "", "command_line": "", "severity": "", "": "",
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
	if alert.namesInText != nil || len(alert.Names()) != 0 {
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
