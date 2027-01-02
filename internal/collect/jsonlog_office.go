package collect

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// The audit log of Microsoft 365: mail rules, rights to mailboxes and links that
// open a file to everybody. The fields are on
// https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema
// No live tenant was used. What a record of UpdateInboxRules holds is not
// described there, so only its known parts are read.

func isOffice(raw record) bool {
	return raw.text("Workload") != "" && raw.text("Operation") != "" && raw["RecordType"] != nil && raw.text("CreationTime") != ""
}

func (c *JSONLogCollector) buildOfficeEvent(r record) *core.SecurityEvent {
	event := officeEvent(c.tag, r)
	if event == nil {
		operation := cutTo(r.text("Operation"), 200)
		event = core.NewSecurityEvent(c.tag, "audit_log", core.SeverityInfo, "Microsoft 365 "+operation)
		event.Details["action"] = operation
		officeCommon(event, r)
	}
	return event
}

func officeCommon(event *core.SecurityEvent, r record) {
	for name, value := range map[string]string{"actor": r.text("UserId"), "initiated_by": r.text("UserId"), "tenant_id": r.text("OrganizationId"),
		"resource": r.text("ObjectId"), "office_event_id": r.text("Id"), "result": r.text("ResultStatus"), "service": strings.ToLower(r.text("Workload"))} {
		if value != "" {
			event.Details[name] = cutTo(value, 2048)
		}
	}
	event.Details["provider"], event.Details["audit_record"] = "office365", true
	if at := r.text("CreationTime"); at != "" {
		if !strings.HasSuffix(at, "Z") {
			at += "Z" // the time is UTC, but the record does not say so
		}
		event.Details["event_time"] = at
	}
	event.SourceIP = officeAddress(r.text("ClientIP", "ClientIPAddress"))
	event.ObservationOnly = true
}

func officeAddress(text string) string {
	if address := ipOnly(text); address != "" {
		return address
	}
	if at, err := netip.ParseAddrPort(text); err == nil {
		return at.Addr().Unmap().String()
	}
	return ""
}

var (
	officeMail = regexp.MustCompile(`[\w.+'-]+@[\w-]+(?:\.[\w-]+)+`)
	// officeForwards are the settings that send mail on.
	officeForwards = []string{"forwardto", "forwardasattachmentto", "redirectto", "forwardingsmtpaddress", "forwardingaddress",
		"blindcopyto", "copyto", "redirectmessageto", "addtorecipients"}
	// officeActions say what a rule does. Every other setting of a rule says for
	// which mail, except those in officePlain.
	officeActions = []string{"movetofolder", "copytofolder", "deletemessage", "softdeletemessage", "markasread", "markimportance", "stopprocessingrules",
		"applycategory", "applysystemcategory", "deletesystemcategory", "pinmessage", "sendtextmessagenotificationto", "delivertomailboxandforward"}
	officePlain = []string{"name", "identity", "mailbox", "priority", "confirm", "force", "whatif", "alwaysdeleteoutlookrulesblob", "domaincontroller", "erroraction", "enabled", "mode", "comments"}
)

type officeSetting struct{ name, value string }

// officeSettings are the settings of a command that were switched on.
func officeSettings(r record, key string) []officeSetting {
	entries, _ := r[key].([]any)
	var out []officeSetting
	for _, entry := range entries[:min(len(entries), 60)] {
		setting, _ := entry.(map[string]any)
		name, value := record(setting).text("Name"), strings.TrimSpace(record(setting).text("Value"))
		if name != "" && value != "" && !strings.EqualFold(value, "false") && value != "$null" {
			out = append(out, officeSetting{name, cutTo(value, 2048)})
		}
	}
	return out
}

func settingOf(settings []officeSetting, names ...string) string {
	for _, name := range names {
		for _, s := range settings {
			if strings.EqualFold(s.name, name) {
				return s.value
			}
		}
	}
	return ""
}

// officeEvent reads the records that matter for an account. It returns nil for
// daily work and for changes that were refused.
func officeEvent(tag string, r record) *core.SecurityEvent {
	if result := strings.ToLower(r.text("ResultStatus")); strings.HasPrefix(result, "fail") || result == "false" {
		return nil
	}
	operation, by := strings.ToLower(r.text("Operation")), r.text("UserId")
	settings := officeSettings(r, "Parameters")
	about := func(kind, summary, person string, details map[string]string) *core.SecurityEvent {
		event := core.NewSecurityEvent(tag, kind, core.SeverityLow, "Microsoft 365: "+summary)
		officeCommon(event, r)
		event.Details["action"], event.Details["user_id"], event.Details["username"] = cutTo(r.text("Operation"), 200), cutTo(person, 512), cutTo(person, 512)
		for name, value := range details {
			if value != "" {
				event.Details[name] = value
			}
		}
		return event
	}
	switch operation {
	case "new-inboxrule", "set-inboxrule", "new-transportrule", "set-transportrule", "set-mailbox", "updateinboxrules":
		details := map[string]string{}
		if operation == "updateinboxrules" { // a rule made in Outlook
			settings = officeSettings(r, "OperationProperties")
			if strings.HasPrefix(strings.ToLower(settingOf(settings, "RuleOperation")), "remove") {
				return nil
			}
			details["mail_rule"] = officeRuleText(settings, func(name string) bool { return name == "ruleactions" || name == "rulecondition" })
			if actions := settingOf(settings, "RuleActions"); strings.Contains(strings.ToLower(actions), "forward") || strings.Contains(strings.ToLower(actions), "redirect") {
				details["forward_to"] = strings.Join(officeMail.FindAllString(actions, 20), ",")
			}
			details["rule_name"] = settingOf(settings, "RuleName")
		} else {
			limited := false
			var to []string
			for _, s := range settings {
				name := strings.ToLower(s.name)
				if slices.Contains(officeForwards, name) {
					to = append(to, officeMail.FindAllString(s.value, 20)...)
				} else if !slices.Contains(officeActions, name) && !slices.Contains(officePlain, name) {
					limited = true
				}
			}
			if operation == "set-mailbox" && settingOf(settings, "ForwardingSmtpAddress", "ForwardingAddress") == "" {
				return nil // another setting of the mailbox
			}
			details["mail_rule"] = officeRuleText(settings, func(name string) bool {
				return !slices.Contains(officePlain, name) && (operation != "set-mailbox" || slices.Contains(officeForwards, name))
			})
			details["forward_to"] = strings.Join(to[:min(len(to), 20)], ",")
			details["rule_name"] = settingOf(settings, "Name")
			if strings.HasPrefix(operation, "new-") && !limited {
				details["mail_rule_for"] = "all mail"
			}
		}
		if details["mail_rule"] == "" {
			return nil
		}
		person := by
		switch operation {
		case "set-mailbox":
			person = cmp.Or(settingOf(settings, "Identity"), by)
		case "new-transportrule", "set-transportrule":
			details["mail_rule_of"] = "everybody"
		default:
			person = cmp.Or(r.text("MailboxOwnerUPN"), settingOf(settings, "Mailbox"), by)
		}
		details["changed_fields"] = "mail rule"
		return about("user_updated", "a mail rule was set", person, details)

	case "add-mailboxpermission", "add-recipientpermission", "add-mailboxfolderpermission", "set-mailboxfolderpermission":
		who, mailbox := settingOf(settings, "User", "Trustee"), settingOf(settings, "Identity")
		system := func(name string) bool { return strings.HasPrefix(strings.ToUpper(name), `NT AUTHORITY\`) }
		if who == "" || system(who) || system(by) {
			return nil // Microsoft does this for each new mailbox
		}
		scope := ""
		if strings.HasSuffix(operation, "mailboxfolderpermission") {
			if !strings.EqualFold(who, "default") && !strings.EqualFold(who, "anonymous") || isOfficeCalendar(mailbox, settingOf(settings, "AccessRights")) {
				return nil // people share calendars, and single folders with each other
			}
			scope = "everybody"
		}
		return about("permission_grant", "a right to a mailbox was given", who, map[string]string{"mailbox": mailbox,
			"mailbox_right": cmp.Or(settingOf(settings, "AccessRights"), "unknown"), "shared_with": scope, "granted_by": by})

	case "anonymouslinkcreated":
		return about("permission_grant", "a link opens a file to everybody", by, map[string]string{"shared_with": "everybody", "shared_file": r.text("ObjectId"), "granted_by": by})
	}
	return nil
}

// officeCalendars are the first letters of the calendar folder, which has its
// name in the language of the mailbox.
var officeCalendars = []string{"calend", "kalend", "kalenteri", "agenda", "naptár", "takvim", "календар", "ημερολόγιο", "予定表", "日历", "日曆", "行事曆", "일정", "ปฏิทิน", "לוח שנה", "التقويم", "lịch"}

// isOfficeCalendar knows a calendar by its name, or by a right that only
// calendars have.
func isOfficeCalendar(mailbox, right string) bool {
	_, folder, _ := strings.Cut(strings.ToLower(mailbox), `:\`)
	return strings.EqualFold(right, "AvailabilityOnly") || strings.EqualFold(right, "LimitedDetails") ||
		slices.ContainsFunc(officeCalendars, func(name string) bool { return strings.HasPrefix(folder, name) })
}

func officeRuleText(settings []officeSetting, wanted func(name string) bool) string {
	var parts []string
	for _, s := range settings {
		if wanted(strings.ToLower(s.name)) {
			parts = append(parts, s.name+": "+s.value)
		}
	}
	return cutTo(strings.Join(parts, "; "), 8<<10)
}

// officeExport takes a record out of the row of Search-UnifiedAuditLog, which
// holds it as text.
func officeExport(raw record) record {
	text, ok := raw["AuditData"].(string)
	if !ok {
		return nil
	}
	var inner record
	if json.Unmarshal([]byte(text), &inner) != nil || !isOffice(inner) {
		return nil
	}
	return inner
}
