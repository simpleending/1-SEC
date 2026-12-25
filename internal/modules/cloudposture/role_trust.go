package cloudposture

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	trustMemory  = 7 * 24 * time.Hour // how long a new outside account stays new
	manyAccounts = 100                // account numbers read from one change
)

var (
	trustChange = regexp.MustCompile(`(?i)update-?assume-?role-?policy|\b(update|updated|modify|modified|edit|edited|change|changed|set)[\s_.-]*(the[\s_.-]*)?(role[\s_.-]*)?trust[\s_.-]*(policy|relationship|rules?)|\btrust[\s_.-]*(policy|relationship|rules?)[\s_.-]*(update|change|modif|edit)`)
	aboutTrust  = regexp.MustCompile(`(?i)\btrust|assume|principal`)
	// A token is read whole, so that the end of a long identifier is no account.
	idToken    = regexp.MustCompile(`[0-9A-Za-z-]{12,}`)
	arnAccount = regexp.MustCompile(`arn:aws[\w-]*:(?:iam|sts)::(\d{12}):`)
	anyAccount = regexp.MustCompile(`(?i)\bany(one|body|\s+aws\s+account)\b`)
	mightyRole = regexp.MustCompile(`(?i)admin|root|owner|power|security|break.?glass|org|automation|deploy`)
	onlyOwnOrg = regexp.MustCompile(`(?i)aws:Principal(Org(ID|Paths)|Account)`)
)

type newTrust struct {
	role string
	at   time.Time
}

// lettingAnyone reads principals, one in each line, or words about them.
func lettingAnyone(words string) bool {
	return anyAccount.MatchString(words) || forAnyone.MatchString(unescaped(words)) || slices.Contains(strings.Split(words, "\n"), "*")
}

// accountNumbers gives the twelve digit account numbers in a text.
func accountNumbers(text string) (found []string) {
	for _, token := range idToken.FindAllString(truncate(text, core.ShortText), 4*manyAccounts) {
		if len(token) == 12 && strings.Trim(token, "0123456789") == "" && !slices.Contains(found, token) && len(found) < manyAccounts {
			found = append(found, token)
		}
	}
	return found
}

// trusted reads who a value lets in. From a policy document only the
// principals of the allowing statements count; other text is read as it is.
func trusted(value any, inside bool, depth int, out *strings.Builder) (policy bool) {
	if depth > 8 || out.Len() > core.ShortText {
		return false
	}
	switch v := value.(type) {
	case string:
		text := strings.TrimSpace(v)
		var inner any
		if len(text) <= core.ShortText && text != "" && (text[0] == '{' || text[0] == '[') && json.Unmarshal([]byte(text), &inner) == nil {
			return trusted(inner, inside, depth+1, out)
		}
		if inside {
			out.WriteString(text + "\n")
		}
	case []any:
		for _, item := range v[:min(len(v), 200)] {
			policy = trusted(item, inside, depth+1, out) || policy
		}
	case map[string]any:
		if effect, _ := field(v, "Effect").(string); strings.EqualFold(effect, "Deny") {
			return true
		}
		for key, item := range v {
			principal := strings.EqualFold(key, "Principal")
			policy = trusted(item, inside || principal, depth+1, out) || principal || policy
		}
	}
	return policy
}

// whoMayAssume reads the accounts that the named details let in. words is the
// text that was read.
func whoMayAssume(event *core.SecurityEvent, keys ...string) (accounts []string, words string) {
	var all strings.Builder
	for _, key := range keys {
		value, ok := event.Details[key]
		if !ok {
			continue
		}
		var part strings.Builder
		if trusted(value, false, 0, &part) {
			all.WriteString(part.String())
		} else if text, ok := value.(string); ok && key != "request" {
			all.WriteString(truncate(text, core.ShortText) + "\n")
		}
	}
	words = all.String()
	return accountNumbers(words), words
}

func roleName(text string) string {
	text = strings.ToLower(strings.TrimSpace(text))
	return text[strings.LastIndexAny(text, "/:")+1:]
}

func requestText(event *core.SecurityEvent, name string) string {
	for _, key := range []string{"request", "requestParameters", "request_parameters"} {
		if request, ok := event.Details[key].(map[string]any); ok {
			if value, ok := field(request, name).(string); ok {
				return value
			}
		}
	}
	return ""
}

// actorAccount is the account of whoever acted.
func actorAccount(event *core.SecurityEvent) string {
	for _, key := range []string{"user", "username", "principal_id"} {
		if found := arnAccount.FindStringSubmatch(truncateText(getStringDetail(event, key))); found != nil {
			return found[1]
		}
	}
	for _, key := range []string{"actor_account", "account_id"} {
		if accounts := accountNumbers(getStringDetail(event, key)); len(accounts) == 1 {
			return accounts[0]
		}
	}
	return ""
}

// checkRoleTrust reports a role that an outside account may now take over, and
// the first use that such an account makes of it.
func (m *Manager) checkRoleTrust(event *core.SecurityEvent, whole, short, user, resource string) {
	role := roleName(cmp.Or(requestText(event, "roleName"), requestText(event, "roleArn"), resource))
	if short == "assumerole" {
		m.checkNewTrustUsed(event, user, role)
		return
	}
	said := getStringDetail(event, "old_value") + "\n" + getStringDetail(event, "new_value")
	isRole := strings.Contains(strings.ToLower(getStringDetail(event, "resource_type")), "role") &&
		aboutTrust.MatchString(truncate(said, core.ShortText))
	if !trustChange.MatchString(whole) && !isRole && !(short == "createrole" && requestText(event, "assumeRolePolicyDocument") != "") {
		return
	}
	after, words := whoMayAssume(event, "new_value", "policy_document", "policy", "assume_role_policy", "trust_policy", "request")
	before, oldWords := whoMayAssume(event, "old_value", "old_policy", "previous_policy")

	var own []string
	for _, text := range []string{resource, requestText(event, "roleArn")} {
		if found := arnAccount.FindStringSubmatch(truncateText(text)); found != nil {
			own = append(own, found[1])
		}
	}
	own = append(own, accountNumbers(getStringDetail(event, "recipient_account"))...)
	own = append(own, actorAccount(event))
	var added []string
	for _, account := range after {
		if !slices.Contains(before, account) && !slices.Contains(own, account) {
			added = append(added, account)
		}
	}

	name := cmp.Or(role, "a role")
	open := lettingAnyone(words) && !lettingAnyone(oldWords)
	raw, _ := json.Marshal(event.Details)
	switch {
	case open && !onlyOwnOrg.Match(raw):
		m.observe(event, core.SeverityCritical, "Anyone May Now Take Over A Role",
			fmt.Sprintf("%s changed who may use the role %s: now any account may. A stranger can use every right of this role. Set the old trust rules back. MITRE ATT&CK T1098.003, T1484.002.", user, name),
			"role_trust_opened")
	case len(added) > 0:
		severity, why := core.SeverityMedium, "Set the old trust rules back unless you know this account."
		if mightyRole.MatchString(role) {
			severity = core.SeverityHigh
		}
		if len(before) == 0 && oldWords == "" && len(own) == 1 && own[0] == "" {
			severity, why = core.SeverityLow, "The record does not say which account is yours, so check this number."
		}
		m.accounts.mu.Lock()
		for _, account := range added[:min(len(added), 10)] {
			m.accounts.trusts.Add(account, newTrust{role: role, at: time.Now()})
		}
		m.accounts.mu.Unlock()
		m.observe(event, severity, "Another Account May Now Use A Role",
			fmt.Sprintf("%s changed who may use the role %s and added the account %s. Whoever owns that account can use every right of this role. %s MITRE ATT&CK T1098.003.", user, name, strings.Join(added[:min(len(added), 5)], ", "), why),
			"role_trust_opened")
	}
}

func (m *Manager) checkNewTrustUsed(event *core.SecurityEvent, user, role string) {
	account := actorAccount(event)
	if account == "" {
		return
	}
	m.accounts.mu.Lock()
	added, ok := m.accounts.trusts.Get(account)
	m.accounts.mu.Unlock()
	if !ok || time.Since(added.at) > trustMemory || added.role != "" && role != "" && added.role != role ||
		!m.path.traces.Add("trust "+account+" "+role, "x") {
		return
	}
	severity := core.SeverityHigh
	if mightyRole.MatchString(role) {
		severity = core.SeverityCritical
	}
	m.observe(event, severity, "Newly Trusted Account Used The Role",
		fmt.Sprintf("%s from the account %s took over the role %s. This account was added to the trust rules only a short time ago. Remove the trust, end the sessions of the role and read what it did. MITRE ATT&CK T1078.004.", user, account, cmp.Or(role, "of the change")),
		"role_trust_used")
}
