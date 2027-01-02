package identity

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	mailRule   = regexp.MustCompile(`(?i)\b(inbox|mailbox|mail|e-?mail|transport|outlook)[\s_-]?(rules?|filters?)\b|\bauto[\s_-]?forward\w*|\bforwarding[\s_-]?(address|smtp)`)
	hidesMail  = regexp.MustCompile(`(?i)\b(rss([\s_-]?(feeds?|subscriptions?))?|deleted\s?items|trash|junk|conversation\s?history|archive)\b|\b(soft)?delete\w*\b|\bmark\w*\s?(as)?\s?read\b`)
	lostMail   = regexp.MustCompile(`(?i)\b(rss[\s_-]?(feeds?|subscriptions?)|deleted\s?items|conversation\s?history|(soft)?delete\w*)\b`)
	alarmWords = regexp.MustCompile(`(?i)\b(phish\w*|hack\w*|fraud\w*|scam|spam|suspicious|security|password|compromised|invoices?|payments?|wire|iban|bank|virus|helpdesk)\b`)
	sendsMail  = regexp.MustCompile(`(?i)\b(forward|redirect)\w*\b[^\n]{0,120}?[\w.+'-]+@([\w-]+(?:\.[\w-]+)+)`)
	ownMail    = regexp.MustCompile(`(?i)@([\w-]+(?:\.[\w-]+)+)`)
)

// checkMailboxRule reports a rule that keeps warnings from the owner of a
// mailbox, or that copies the mail to somebody outside.
func (m *Monitor) checkMailboxRule(event *core.SecurityEvent) {
	text := getStringDetail(event, "mail_rule") // the settings of the rule, from a reader that knows them
	if text == "" {
		changed := core.DetailList(event, "changed_fields", ",")
		if !mailRule.MatchString(changed + " " + getStringDetail(event, "action") + " " + event.Summary) {
			return
		}
		data, _ := json.Marshal(event.Details)
		text = string(data)
	}
	text, _ = core.ScanText(text, core.ShortText)
	where := "in the mailbox of " + getStringDetail(event, "user_id")
	if getStringDetail(event, "mail_rule_of") == "everybody" {
		where = "for the mail of the whole company, made by " + getStringDetail(event, "initiated_by") + ","
	}
	all := getStringDetail(event, "mail_rule_for") == "all mail" && lostMail.MatchString(text)
	if all || hidesMail.MatchString(text) && alarmWords.MatchString(text) {
		what := "mail about invoices or security"
		if all {
			what = "all new mail"
		}
		m.raiseAlert(event, core.SeverityHigh, "Mailbox Rule Hides Warnings",
			fmt.Sprintf("A new rule %s puts %s out of sight. The person does not see that somebody else uses the mailbox. Ask the person. If they did not make the rule, remove it, end all sessions and change the password. MITRE ATT&CK T1564.008.", where, what),
			"mailbox_rule")
		return
	}
	if to := outsideAddress(event, text); to != "" {
		m.raiseAlert(event, core.SeverityMedium, "Mail Is Copied To Another Organisation",
			fmt.Sprintf("A new rule %s sends the mail to %s. Ask the person whether they made it. MITRE ATT&CK T1114.003.", where, to),
			"mailbox_rule")
	}
}

// outsideAddress gives the domain outside the organisation to which a rule sends mail.
func outsideAddress(event *core.SecurityEvent, text string) string {
	own := ownDomain(event)
	outside := func(domain string) bool {
		return own != domain && !strings.HasSuffix(own, "."+domain) && (own == "" || !strings.HasSuffix(domain, "."+own))
	}
	if known := getStringDetail(event, "forward_to"); known != "" || getStringDetail(event, "mail_rule") != "" {
		for _, found := range ownMail.FindAllStringSubmatch(known, 20) {
			if domain := strings.ToLower(found[1]); outside(domain) {
				return domain
			}
		}
		return ""
	}
	if found := sendsMail.FindStringSubmatch(text); found != nil && outside(strings.ToLower(found[2])) {
		return found[2]
	}
	return ""
}

// checkSharing reports a right to a mailbox and a link that opens a file to
// everybody. Both are daily work in many companies, so the person gets a
// question once a day, not an alarm.
func (m *Monitor) checkSharing(event *core.SecurityEvent) (known bool) {
	by, everybody := getStringDetail(event, "granted_by"), getStringDetail(event, "shared_with") == "everybody"
	if mailbox, right := getStringDetail(event, "mailbox"), getStringDetail(event, "mailbox_right"); right != "" {
		who, severity := getStringDetail(event, "user_id"), core.SeverityLow
		switch {
		case everybody:
			who, severity = "Everybody in the company", core.SeverityMedium
			if strings.EqualFold(getStringDetail(event, "user_id"), "anonymous") {
				who = "Everybody, also outside the company,"
			}
		case strings.EqualFold(who, by):
			severity = core.SeverityMedium
		}
		if m.sharedBefore("mailbox", mailbox, who) {
			return true
		}
		m.raiseAlert(event, severity, "Somebody May Use Another Mailbox",
			fmt.Sprintf("%s got the right %q to the mailbox %s from %s. Ask the owner of the mailbox whether this is wanted. MITRE ATT&CK T1098.002.", who, right, mailbox, by),
			"mailbox_right")
		return true
	}
	if everybody {
		if !m.sharedBefore("link", getStringDetail(event, "tenant_id"), by) {
			m.raiseAlert(event, core.SeverityLow, "A Link Opens A File To Everybody",
				fmt.Sprintf("%s made a link with which everybody can open %s without signing in. Ask whether this file may be public. Further links of the same person today raise no alert.", by, getStringDetail(event, "shared_file")),
				"open_link")
		}
		return true
	}
	return false
}

func (m *Monitor) sharedBefore(parts ...string) bool {
	key := strings.ToLower(strings.Join(parts, "\x00"))
	last, known := m.shared.Get(key)
	if known && time.Since(last) < 24*time.Hour {
		return true
	}
	m.shared.Add(key, time.Now())
	return false
}

func ownDomain(event *core.SecurityEvent) string {
	for _, key := range []string{"user_id", "email", "username", "initiated_by"} {
		if own := ownMail.FindStringSubmatch(getStringDetail(event, key)); own != nil {
			return strings.ToLower(own[1])
		}
	}
	return ""
}
