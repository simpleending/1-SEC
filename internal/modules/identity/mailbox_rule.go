package identity

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	mailRule   = regexp.MustCompile(`(?i)\b(inbox|mailbox|mail|e-?mail|transport|outlook)[\s_-]?(rules?|filters?)\b|\bauto[\s_-]?forward\w*|\bforwarding[\s_-]?(address|smtp)`)
	hidesMail  = regexp.MustCompile(`(?i)\b(rss([\s_-]?(feeds?|subscriptions?))?|deleted\s?items|trash|junk|conversation\s?history|archive)\b|\bdelete\w*\b|\bmark\w*\s?(as)?\s?read\b`)
	alarmWords = regexp.MustCompile(`(?i)\b(phish\w*|hack\w*|fraud\w*|scam|spam|suspicious|security|password|compromised|invoices?|payments?|wire|iban|bank|virus|helpdesk)\b`)
	sendsMail  = regexp.MustCompile(`(?i)\b(forward|redirect)\w*\b[^\n]{0,120}?[\w.+'-]+@([\w-]+(?:\.[\w-]+)+)`)
	ownMail    = regexp.MustCompile(`(?i)@([\w-]+(?:\.[\w-]+)+)`)
)

// checkMailboxRule reports a rule that keeps warnings from the owner of a
// mailbox, or that copies the mail to somebody outside.
func (m *Monitor) checkMailboxRule(event *core.SecurityEvent) {
	changed := core.DetailList(event, "changed_fields", ",")
	data, _ := json.Marshal(event.Details)
	text, _ := core.ScanText(string(data), core.ShortText)
	if !mailRule.MatchString(changed + " " + getStringDetail(event, "action") + " " + event.Summary) {
		return
	}
	user := getStringDetail(event, "user_id")
	switch to := sendsMail.FindStringSubmatch(text); {
	case hidesMail.MatchString(text) && alarmWords.MatchString(text):
		m.raiseAlert(event, core.SeverityHigh, "Mailbox Rule Hides Warnings",
			fmt.Sprintf("A new rule in the mailbox of %s puts mail about invoices or security out of sight. The person does not see that somebody else uses the mailbox. Remove the rule, end all sessions and change the password. MITRE ATT&CK T1564.008.", user),
			"mailbox_rule")
	case to != nil && !strings.HasSuffix(strings.ToLower(ownDomain(event)), strings.ToLower(to[2])):
		m.raiseAlert(event, core.SeverityMedium, "Mail Is Copied To Another Organisation",
			fmt.Sprintf("A new rule in the mailbox of %s sends the mail to %s. Ask the person whether they made it. MITRE ATT&CK T1114.003.", user, to[2]),
			"mailbox_rule")
	}
}

func ownDomain(event *core.SecurityEvent) string {
	for _, key := range []string{"user_id", "email", "username", "initiated_by"} {
		if own := ownMail.FindStringSubmatch(getStringDetail(event, key)); own != nil {
			return own[1]
		}
	}
	return ""
}
