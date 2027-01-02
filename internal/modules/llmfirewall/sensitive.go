package llmfirewall

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

// Keys and personal data in prompts and answers. The kinds are those of
// core.SensitiveKinds.

const (
	nationalID   = "national_id" // all national numbers together
	sensitiveMax = 200           // values in one text
	allowedMax   = 200
)

type sensitiveSettings struct {
	set     bool              // the block exists
	kinds   map[string]string // kind to action, only where one was chosen
	allowed map[string]bool
}

func readSensitiveSettings(raw any) (s sensitiveSettings, err error) {
	s = sensitiveSettings{kinds: map[string]string{}, allowed: map[string]bool{}}
	if raw == nil {
		return s, nil
	}
	s.set = true
	b, err := settingsBlock("sensitive_text", raw, "kinds", "allow")
	if err != nil {
		return s, err
	}
	if value, set := b.values["kinds"]; set {
		names := []string{nationalID}
		for i := range core.SensitiveKinds {
			names = append(names, core.SensitiveKinds[i].Name)
		}
		kinds, err := settingsBlock("sensitive_text.kinds", value, names...)
		if err != nil {
			return s, err
		}
		for name := range kinds.values {
			if s.kinds[name], err = kinds.oneOf(name, "", actionOff, actionObserve, actionMask, actionBlock); err != nil {
				return s, err
			}
		}
	}
	values, err := b.list("allow", allowedMax, 200)
	for _, value := range values {
		for _, mask := range []string{"KEY", "EMAIL", "ID"} {
			s.allowed[sameValue(mask, value)] = true
		}
	}
	return s, err
}

// sameValue is equal for two ways of writing the same value: a number with
// other blanks, an address in capitals. Another letter makes another password.
// The mask says what the value is.
func sameValue(mask, value string) string {
	switch mask {
	case "KEY", "PASSWORD":
		return "secret " + value
	case "EMAIL":
		return "mail " + strings.ToLower(value)
	}
	return "number " + strings.ToLower(strings.NewReplacer(" ", "", "-", "", "\u00a0", "").Replace(value))
}

// actionFor is the choice for a kind, or else for its group. Mail addresses and
// phone numbers are ordinary in a chat, so they need a choice of their own.
func (c *chatSettings) actionFor(kind *core.SensitiveKind) string {
	if action, set := c.sensitive.kinds[kind.Name]; set {
		return action
	}
	if action, set := c.questions.personalActions[kind.Name]; set {
		return action
	}
	if kind.Mask == "ID" {
		if action, set := c.sensitive.kinds[nationalID]; set {
			return action
		}
	}
	switch {
	case kind.Name == "email" || kind.Name == "phone":
		return actionOff
	case kind.Secret:
		return c.check.actions[groupSecrets]
	}
	return c.check.actions[groupPersonal]
}

// wanted leaves out a kind only if somebody turned off this kind. A group that
// is off still raises its alerts.
func (f *Firewall) wanted(kind *core.SensitiveKind) bool {
	own := f.chat.sensitive.kinds
	if action, set := own[kind.Name]; set {
		return action != actionOff
	}
	if kind.Mask == "ID" && own[nationalID] == actionOff {
		return false
	}
	return kind.Name != "email" && kind.Name != "phone"
}

func (f *Firewall) findSensitive(text string) []core.SensitiveMatch {
	key := hashOf("sensitive", text)
	if found, known := f.checks.where.Get(key); known {
		return found
	}
	found := core.FindSensitive(text, f.wanted, sensitiveMax)
	found = slices.DeleteFunc(found, func(m core.SensitiveMatch) bool {
		value := text[m.Begin:m.End]
		_, home, _ := strings.Cut(value, "@")
		return f.chat.sensitive.allowed[sameValue(m.Kind.Mask, value)] || m.Kind.Name == "email" && f.chat.sensitive.allowed[sameValue("EMAIL", "@"+home)] ||
			strings.HasPrefix(value, "pk_") // Stripe's public key is made to be seen
	})
	f.checks.where.Add(key, found)
	return found
}

// sensitiveFindings names what was found, one finding for each kind.
func (f *Firewall) sensitiveFindings(found []core.SensitiveMatch, answer bool) (result []Finding) {
	for _, m := range found {
		finding := Finding{Group: groupPersonal, Rule: m.Kind.Name, severity: core.SeverityMedium, exact: m.Sure, Action: f.chat.actionFor(m.Kind)}
		if m.Kind.Secret {
			finding.Group = groupSecrets
		}
		if answer {
			finding.severity = leakRule(m).severity
		} else if m.Kind.Name == "email" || m.Kind.Name == "phone" || !m.Sure {
			finding.severity = core.SeverityLow
		}
		if at := slices.IndexFunc(result, func(o Finding) bool { return o.Rule == finding.Rule }); at < 0 {
			result = append(result, finding)
		} else if finding.severity > result[at].severity {
			result[at] = finding
		}
	}
	return result
}

// leakRule is the alert about such a value in an answer.
func leakRule(m core.SensitiveMatch) answerFinding {
	rule, severity := OutputRule{Name: "api_key_leak", Category: "secret_leak"}, core.SeverityCritical
	if !m.Kind.Secret {
		rule.Category = "pii_leak"
	}
	switch m.Kind.Name {
	case "private_key":
		rule.Name = "private_key_leak"
	case "gcp_service_account":
		rule.Name = "gcp_service_account"
	case "login_address":
		rule.Name, severity = "connection_string", core.SeverityHigh
	case "jwt":
		rule.Name, severity = "jwt_token_leak", core.SeverityHigh
	case "password":
		rule.Name, severity = "generic_password_leak", core.SeverityHigh
	case "card":
		rule.Name = "pii_credit_card"
	case "us_ssn":
		rule.Name = "pii_ssn"
	case "iban": // the customer's own number is an ordinary answer
		rule.Name, severity = "pii_iban", core.SeverityMedium
	case "email", "phone":
		rule.Name, severity = "pii_contact", core.SeverityLow
	default:
		if !m.Kind.Secret {
			rule.Name, severity = "pii_national_number", core.SeverityMedium
		}
	}
	if !m.Sure {
		severity = core.SeverityLow
	}
	return answerFinding{rule: rule, severity: severity, kinds: []string{m.Kind.Name}}
}

// leaks turns the values in an answer into alerts, one for each rule.
func leaks(text string, found []core.SensitiveMatch) (result []answerFinding) {
	numbers := map[string]bool{}
	for _, m := range found {
		leak := leakRule(m)
		if m.Kind.Name == "us_ssn" {
			if numbers[text[m.Begin:m.End]] = true; len(numbers) > 1 {
				leak.severity = core.SeverityCritical // a list of them is no part number
			}
		}
		at := slices.IndexFunc(result, func(o answerFinding) bool { return o.rule.Name == leak.rule.Name })
		if at < 0 {
			result = append(result, leak)
			continue
		}
		result[at].severity = max(result[at].severity, leak.severity)
		if !slices.Contains(result[at].kinds, m.Kind.Name) {
			result[at].kinds = append(result[at].kinds, m.Kind.Name)
		}
	}
	return result
}

// tellSensitivePrompt raises one alert an hour for the same kinds from the same
// person. Personal data in a prompt is often meant to be there, so it raises an
// alert only if somebody set up sensitive_text.
func (f *Firewall) tellSensitivePrompt(event *core.SecurityEvent, found []core.SensitiveMatch) {
	counts := map[string]int{}
	severity, kept := core.SeverityLow, true // kept from the model
	for _, m := range found {
		if !m.Sure || !m.Kind.Secret && !f.chat.sensitive.set {
			continue
		}
		counts[m.Kind.Name]++
		if action := f.chat.actionFor(m.Kind); event.Source != checkSource || action != actionMask && action != actionBlock {
			kept = false
		}
		if m.Kind.Name != "email" && m.Kind.Name != "phone" {
			severity = core.SeverityMedium
		}
	}
	kinds := slices.Sorted(maps.Keys(counts))
	if len(kinds) == 0 || !f.firstTime(toldMemory, append([]string{"sensitive prompt", sessionKey(event), getStringDetail(event, "user_id")}, kinds...)...) {
		return
	}
	derived := core.NewDerivedEvent(event, ModuleName, "llm_prompt_sensitive_data", severity,
		"A prompt holds keys or personal data: "+strings.Join(kinds, ", "))
	derived.SourceIP = event.SourceIP
	derived.Details["kinds"], derived.Details["counts"] = kinds, counts
	for _, name := range []string{"session_id", "user_id", "app"} {
		if value := getStringDetail(event, name); value != "" {
			derived.Details[name] = value
		}
	}
	if f.bus != nil {
		_ = f.bus.PublishEvent(derived)
	}
	result, advice := "The model and its provider may now have it.", []string{"Replace a key that was sent to a model of somebody else",
		"Use the mask action of sensitive_text, so that the model gets a placeholder", "Tell people what may go into a chat"}
	if kept {
		result, advice = "1-SEC answered your application with the action mask or block, so the model does not get it if your application follows that.", advice[2:]
	}
	alert := core.NewAlert(derived, "Keys or Personal Data in a Prompt",
		fmt.Sprintf("A prompt to the assistant holds: %s. %s This alert does not repeat the values.", strings.Join(kinds, ", "), result))
	alert.Mitigations = advice
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}

// ── Placeholders ────────────────────────────────────────────────────────────

const (
	keptRequests = 10000
	keptBytes    = 64 << 10 // values of one request
	keptFor      = 10 * time.Minute
)

// placeholders keeps the masked values of a request until its answer comes.
// They are in memory only, encrypted with a key that is made from a secret of
// this process and the names of the request.
type placeholders struct {
	mu     sync.Mutex
	secret [32]byte
	kept   *lru.Cache[[sha256.Size]byte, sealedValues]
}

type sealedValues struct {
	data []byte
	at   time.Time
}

func newPlaceholders() *placeholders {
	p := &placeholders{}
	_, _ = rand.Read(p.secret[:])
	p.kept, _ = lru.New[[sha256.Size]byte, sealedValues](keptRequests)
	return p
}

func (p *placeholders) cipher(key [sha256.Size]byte) cipher.AEAD {
	mac := hmac.New(sha256.New, p.secret[:])
	mac.Write(key[:])
	block, _ := aes.NewCipher(mac.Sum(nil))
	sealed, _ := cipher.NewGCM(block)
	return sealed
}

// keep reports whether the values can be put back later.
func (p *placeholders) keep(key [sha256.Size]byte, values map[string]string) bool {
	size := 0
	for _, value := range values {
		size += len(value)
	}
	if size > keptBytes {
		return false
	}
	data, err := json.Marshal(values)
	if err != nil {
		return false
	}
	sealed := p.cipher(key)
	nonce := make([]byte, sealed.NonceSize())
	_, _ = rand.Read(nonce)
	p.mu.Lock()
	defer p.mu.Unlock()
	for { // the oldest come first
		_, oldest, ok := p.kept.GetOldest()
		if !ok || time.Since(oldest.at) < keptFor {
			break
		}
		p.kept.RemoveOldest()
	}
	p.kept.Add(key, sealedValues{sealed.Seal(nonce, nonce, data, nil), time.Now()})
	return true
}

func (p *placeholders) values(key [sha256.Size]byte) map[string]string {
	p.mu.Lock()
	kept, ok := p.kept.Peek(key)
	p.mu.Unlock()
	if !ok || time.Since(kept.at) >= keptFor {
		return nil
	}
	sealed := p.cipher(key)
	data, err := sealed.Open(nil, kept.data[:sealed.NonceSize()], kept.data[sealed.NonceSize():], nil)
	values := map[string]string{}
	if err != nil || json.Unmarshal(data, &values) != nil {
		return nil
	}
	return values
}

// placesOf names the request whose values belong together. Another key or
// person with the same request ID gets nothing.
func (r CheckRequest) placesOf() [sha256.Size]byte {
	return hashOf("values", r.Caller, r.RequestID, r.UserID, r.TenantID)
}

var placeholder = regexp.MustCompile(`\[(?:KEY|PASSWORD|CARD|IBAN|ID|EMAIL|PHONE|NAME|ADDRESS|BIRTHDATE)_\d{1,4}\]`)

type edit struct {
	begin, end int
	text       string
}

// rewrite masks what has to be masked in every text and puts the values of the
// prompt back into an answer. It returns no texts when nothing changes. For an
// answer, held says how much of the end of each text can still change.
func (f *Firewall) rewrite(r CheckRequest, found [][]core.SensitiveMatch, cuts [][]edit) (texts []string, restorable bool, held []int) {
	kept := map[string]string{} // placeholder to value
	if r.RequestID != "" {
		if before := f.checks.values.values(r.placesOf()); before != nil {
			kept = before
		}
	}
	names := map[string]string{} // value to placeholder
	last := map[string]int{}     // the last number for each mask
	for name, value := range kept {
		mask, _, _ := strings.Cut(name[1:], "_")
		names[sameValue(mask, value)] = name
	}
	taken := map[string]bool{}
	for _, m := range r.Messages {
		for _, name := range placeholder.FindAllString(m.Text, -1) {
			taken[name] = true
		}
	}
	changed, masked := false, 0
	for i, m := range r.Messages {
		if r.isSource(m) {
			texts, held = append(texts, m.Text), append(held, 0)
			continue
		}
		var edits []edit
		for _, match := range found[i] {
			if m.Fixed || f.chat.actionFor(match.Kind) != actionMask {
				continue
			}
			value := m.Text[match.Begin:match.End]
			same := sameValue(match.Kind.Mask, value)
			name, known := names[same]
			for !known {
				last[match.Kind.Mask]++
				name = fmt.Sprintf("[%s_%d]", match.Kind.Mask, last[match.Kind.Mask])
				_, used := kept[name]
				known = !used && !taken[name]
			}
			if _, known = kept[name]; !known {
				names[same], kept[name] = name, value
			}
			edits = append(edits, edit{match.Begin, match.End, name})
			masked++
		}
		// A command could send the value away in more ways than anybody can list.
		if r.Direction == "answer" && !m.Fixed && r.Target != targetShell {
			edits = append(edits, putBack(m.Text, kept, taken, found[i])...)
		}
		if !m.Fixed {
			edits = append(edits, cuts[i]...)
		}
		texts = append(texts, apply(m.Text, edits))
		if r.Direction == "answer" {
			held = append(held, f.heldBack(m.Text, found[i], edits))
		}
		changed = changed || len(edits) > 0
	}
	if r.Direction == "prompt" && masked > 0 && r.RequestID != "" {
		if restorable = f.checks.values.keep(r.placesOf(), kept); !restorable {
			f.checks.notKept.Add(1)
		}
	}
	if !changed {
		return nil, false, held
	}
	return texts, restorable, held
}

// putBack finds the placeholders of the prompt in an answer. In an address or
// a tag they stay: a planted order could make the model send the value away.
func putBack(text string, kept map[string]string, taken map[string]bool, found []core.SensitiveMatch) (edits []edit) {
	for _, at := range placeholder.FindAllStringIndex(text, -1) {
		name := text[at[0]:at[1]]
		value, known := kept[name]
		if !known || !taken[name] || carriesAway(text, at[0], at[1]) ||
			slices.ContainsFunc(found, func(m core.SensitiveMatch) bool { return m.Begin < at[1] && at[0] < m.End }) {
			continue
		}
		edits = append(edits, edit{at[0], at[1], value})
	}
	return edits
}

var opensTag = regexp.MustCompile(`<[A-Za-z/!]`)

func carriesAway(text string, begin, end int) bool {
	const blank = " \t\r\n"
	before, after := text[max(0, begin-4096):begin], text[end:]
	if cut := strings.IndexAny(after, blank); cut >= 0 {
		after = after[:cut]
	}
	word := before[strings.LastIndexAny(before, blank)+1:] + after
	if strings.ContainsAny(word, `/\?&=%`) || strings.Contains(strings.ToLower(word), "www.") {
		return true
	}
	if at := strings.LastIndex(before, "]("); at >= 0 && !strings.Contains(before[at:], ")") {
		return true
	}
	tags := opensTag.FindAllStringIndex(before, -1)
	return len(tags) > 0 && !strings.Contains(before[tags[len(tags)-1][0]:], ">")
}

func apply(text string, edits []edit) string {
	if len(edits) == 0 {
		return text
	}
	slices.SortStableFunc(edits, func(a, b edit) int { return a.begin - b.begin })
	var b strings.Builder
	from := 0
	for _, e := range edits {
		if e.begin < from { // two of them touch the same words: everything goes
			from = max(from, e.end)
			continue
		}
		b.WriteString(text[from:e.begin])
		b.WriteString(e.text)
		from = e.end
	}
	b.WriteString(text[from:])
	return b.String()
}
