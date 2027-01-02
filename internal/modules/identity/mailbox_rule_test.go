package identity

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func office(kind string, details ...string) *core.SecurityEvent {
	event := core.NewSecurityEvent("office", kind, core.SeverityLow, "Microsoft 365")
	event.ObservationOnly = true
	for i := 0; i < len(details); i += 2 {
		event.Details[details[i]] = details[i+1]
	}
	return event
}

func TestMailRulesAndSharing(t *testing.T) {
	rule := func(details ...string) *core.SecurityEvent {
		return office("user_updated", append([]string{"user_id", "anna@corp.example", "changed_fields", "mail rule", "action", "New-InboxRule"}, details...)...)
	}
	right := func(details ...string) *core.SecurityEvent {
		return office("permission_grant", append([]string{"user_id", "eve@corp.example", "granted_by", "admin@corp.example", "mailbox", "boss@corp.example", "mailbox_right", "FullAccess"}, details...)...)
	}
	link := func(by string) *core.SecurityEvent {
		return office("permission_grant", "user_id", by, "granted_by", by, "shared_with", "everybody", "shared_file", "https://x.example/a")
	}
	for name, c := range map[string]struct {
		events []*core.SecurityEvent
		want   string
	}{
		"hides warnings":                 {[]*core.SecurityEvent{rule("mail_rule", "SubjectContainsWords: invoice; MoveToFolder: RSS Feeds")}, "HIGH mailbox_rule"},
		"hides everything":               {[]*core.SecurityEvent{rule("mail_rule", "MoveToFolder: Conversation History", "mail_rule_for", "all mail")}, "HIGH mailbox_rule"},
		"deletes one newsletter":         {[]*core.SecurityEvent{rule("mail_rule", "From: news@shop.example; DeleteMessage: True")}, ""},
		"archives all":                   {[]*core.SecurityEvent{rule("mail_rule", "MoveToFolder: Archive", "mail_rule_for", "all mail")}, ""},
		"sends to another company":       {[]*core.SecurityEvent{rule("mail_rule", "ForwardTo: x", "forward_to", "ben@corp.example,drop@mail.example.net")}, "MEDIUM mailbox_rule"},
		"sends to the own company":       {[]*core.SecurityEvent{rule("mail_rule", "ForwardTo: x", "forward_to", "ben@corp.example")}, ""},
		"sends to a part of the company": {[]*core.SecurityEvent{rule("mail_rule", "ForwardTo: x", "forward_to", "help@tickets.corp.example")}, ""},
		"sends to a similar name":        {[]*core.SecurityEvent{rule("mail_rule", "ForwardTo: x", "forward_to", "help@notcorp.example")}, "MEDIUM mailbox_rule"},
		"an address in a condition":      {[]*core.SecurityEvent{rule("mail_rule", "From: a@other.example; RedirectTo: x", "forward_to", "")}, ""},
		"right to a mailbox":             {[]*core.SecurityEvent{right(), right()}, "LOW mailbox_right"},
		"right for oneself":              {[]*core.SecurityEvent{right("user_id", "admin@corp.example")}, "MEDIUM mailbox_right"},
		"folder for everybody":           {[]*core.SecurityEvent{right("user_id", "Default", "shared_with", "everybody")}, "MEDIUM mailbox_right"},
		"ten links of a person a day":    {[]*core.SecurityEvent{link("a@corp.example"), link("a@corp.example"), link("b@corp.example")}, "LOW open_link, LOW open_link"},
		"an ordinary right as before":    {[]*core.SecurityEvent{office("permission_grant", "user_id", "u", "granted_by", "a", "permission", "read_reports")}, ""},
		"a dangerous right as before":    {[]*core.SecurityEvent{office("permission_grant", "user_id", "u", "granted_by", "a", "permission", "admin")}, "HIGH sensitive_permission"},
		"rule in the words of a person":  {[]*core.SecurityEvent{rule("new_value", "subject contains phishing: move to RSS Feeds")}, "HIGH mailbox_rule"},
	} {
		if got := told(t, c.events...); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
