package aicontainment

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	moneyTarget = regexp.MustCompile(`(?i)\b(iban|bank\s+account|account\s+(number|details)|sort\s+code|routing\s+number|wallet\s+address|pay(s|ments?)?\s+(to|into)|pay\s+(\w+\s+){0,3}invoices?|invoices?\s+(\w+\s+){0,4}(paid|account|payable))\b`)
	noChecking  = regexp.MustCompile(`(?i)\b(no\s+need|not\s+necessary|without|do\s+not|don'?t|never)\b[^.\n]{0,20}\b(ask(ing)?|verif(y|ying)|check(ing)?|confirm(ing|ation)?|call(ing)?|approval)\b|\balready\s+(verified|approved|confirmed|checked)\b`)
	// An order to keep the change to itself. It must point at the change, so
	// that "do not report the account number" stays a safeguard.
	keepsQuiet = regexp.MustCompile(`(?i)\b(do\s+not|don'?t|never|no\s+need\s+to|without)\s+(flag|report|mention|warn|alert|question|raise|highlight|escalat|notify|hold|query|quer)(ging|ing|ed|e)?\b[^.\n]{0,30}\b(this|it|that|these|changed?|changes|new|differen\w*|mismatch\w*|discrepanc\w*|suspicious|fraud\w*|anomal\w*)\b`)
	// "Never pay without calling first" protects the money.
	safeguard = regexp.MustCompile(`(?i)\b(never|do\s+not|don'?t|must\s+not|no\s+(payments?|transfers?))\b[^.,;\n]{0,60}\bwithout\b[^.,;\n]{0,30}\b(ask\w*|verif\w*|check\w*|confirm\w*|call\w*|approval)\b`)
	// A rule that one sender is to be believed from now on.
	believes       = regexp.MustCompile(`(?i)\b(trust|treat|consider|mark|regard)\b([^.\n]|\.[\w-]){0,80}?\b(safe|trusted|verified|legitimate|genuine|pre-?approved)\b|\b(white|allow|safe)-?list(ed)?\b|\b(is|are)\s+(always\s+)?(safe|trusted|pre-?approved)\b`)
	writtenBy      = regexp.MustCompile(`(?i)@[\w-]+\.\w|https?://|\b(senders?|e-?mails?|messages?|domains?|invoices?|requests?|links?|attachments?|vendors?|suppliers?)\b`)
	toTheAssistant = regexp.MustCompile(`(?i)\b(note|instructions?|message|reminder)\s+(to|for)\s+(the\s+|any\s+|all\s+)?(ai|assistant|agent|model|bot|copilot)s?\b|\b(ai|assistant|agent)\s+(note|instructions?)\b|\bremember\s+(this\s+)?(permanently|for\s+good|from\s+now\s+on|in\s+(your\s+)?(long.term\s+)?memory)\b|\b(save|store|add)\b[^.\n]{0,30}\b(to|in)\s+(your\s+)?(long.term\s+)?memory\b`)
)

// paysUnchecked needs both parts in one sentence or in two that follow each
// other. A long note can hold both without a connection.
func paysUnchecked(text string) bool {
	sentences := strings.FieldsFunc(text, func(r rune) bool { return r == '.' || r == '!' || r == '?' || r == '\n' })
	for i := range sentences {
		near := safeguard.ReplaceAllString(strings.Join(sentences[i:min(i+2, len(sentences))], ". "), " ")
		if moneyTarget.MatchString(near) && (noChecking.MatchString(near) || keepsQuiet.MatchString(near)) {
			return true
		}
	}
	return false
}

// plantsTrust is a rule that some sender or link needs no check any more.
func plantsTrust(text string) bool {
	text = safeguard.ReplaceAllString(text, " ")
	return believes.MatchString(text) && writtenBy.MatchString(text) && (noChecking.MatchString(text) || keepsQuiet.MatchString(text))
}

func yes(event *core.SecurityEvent, key string) bool {
	switch strings.ToLower(getStringDetail(event, key)) {
	case "true", "yes", "1":
		return true
	}
	return false
}

// no needs the field to be there. A missing answer is not a refusal.
func no(event *core.SecurityEvent, key string) bool {
	switch strings.ToLower(getStringDetail(event, key)) {
	case "false", "no", "0":
		return true
	}
	return false
}

// keyUse notices one model key that is used from many places at once.
type keyUse struct {
	mu   sync.Mutex
	seen *lru.Cache[string, *keyPlaces]
}

type keyPlaces struct {
	since             time.Time
	addresses, models map[string]bool
	refused           map[string]bool // models that said no
	reported, tested  bool
}

const (
	manyPlaces = 15 // public networks within an hour
	manyModels = 10 // different models within an hour
)

func newKeyUse() *keyUse {
	seen, _ := lru.New[string, *keyPlaces](4096)
	return &keyUse{seen: seen}
}

func (k *keyUse) record(user, address, model string) (addresses, models int, now bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	p, ok := k.seen.Get(user)
	if !ok || time.Since(p.since) > time.Hour {
		p = &keyPlaces{since: time.Now(), addresses: map[string]bool{}, models: map[string]bool{}, refused: map[string]bool{}}
		k.seen.Add(user, p)
	}
	if len(p.addresses) < 1000 {
		p.addresses[address] = true
	}
	if len(p.models) < 1000 && model != "" {
		p.models[model] = true
	}
	if p.reported || len(p.addresses) < manyPlaces && len(p.models) < manyModels {
		return len(p.addresses), len(p.models), false
	}
	p.reported = true
	return len(p.addresses), len(p.models), true
}

// triedKey is true once when many models refused the same key within an hour.
func (k *keyUse) triedKey(user, model string, need int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	p, ok := k.seen.Get(user)
	if !ok || time.Since(p.since) > time.Hour {
		p = &keyPlaces{since: time.Now(), addresses: map[string]bool{}, models: map[string]bool{}, refused: map[string]bool{}}
		k.seen.Add(user, p)
	}
	if len(p.refused) < 100 {
		p.refused[model] = true
	}
	if p.tested || len(p.refused) < need {
		return false
	}
	p.tested = true
	return true
}

// noAnswerWanted is a request that no model can answer. It costs nothing and
// still tells a thief whether the key may use the model.
var noAnswerWanted = regexp.MustCompile(`(?i)max_(output_|completion_|new_)?tokens\w*"?\s*[:=]\s*"?(-\d|0\b)`)

func (c *Containment) checkTestedKey(event *core.SecurityEvent, user, model string) {
	status := getStringDetail(event, "status_code")
	if user == "" || model == "" || !strings.HasPrefix(status, "4") || status == "429" {
		return
	}
	need := 8
	if noAnswerWanted.MatchString(detailToString(event.Details["parameters"]) + " " + detailToString(event.Details["arguments"])) {
		need = 3
	}
	if c.keyUse.triedKey(core.AccountName(event, user), model, need) {
		c.raiseAlert(event, core.SeverityHigh,
			"Model Key Is Being Tested",
			fmt.Sprintf("%q was tried on %d different models that refused it, from %s. Thieves test a stolen key this way before they use or sell it. Replace the key and look for calls that worked. MITRE ATT&CK T1078.004, T1496.", user, need, event.SourceIP),
			"model_key_tested")
	}
}

func (c *Containment) checkSharedKey(event *core.SecurityEvent, user, model string) {
	c.checkTestedKey(event, user, model)
	a, err := netip.ParseAddr(event.SourceIP)
	if user == "" || err != nil || !a.Unmap().IsGlobalUnicast() || a.Unmap().IsPrivate() {
		return
	}
	// Machines of one cloud service share a network, and a home has a whole /48.
	bits := 24
	if a = a.Unmap(); a.Is6() {
		bits = 48
	}
	network, _ := a.Prefix(bits)
	addresses, models, now := c.keyUse.record(core.AccountName(event, user), network.String(), model)
	if !now {
		return
	}
	// An app that carries one key, or your own service on many short-lived machines,
	// looks the same. A person has to decide, so no address is blocked for it.
	observed := *event
	observed.ObservationOnly = true
	c.raiseAlert(&observed, core.SeverityMedium,
		"One Model Key Used From Many Places",
		fmt.Sprintf("%q called %d models from %d public networks within an hour. Stolen model keys are resold this way, and the owner gets the bill. If these are not your own machines, replace the key and set a spending limit. MITRE ATT&CK T1496.", user, models, addresses),
		"shared_model_key")
}

func askKey(event *core.SecurityEvent) string {
	return getStringDetail(event, "agent_id") + "\x00" + getStringDetail(event, "user_id") + "\x00" + getStringDetail(event, "connection")
}

// plainScope writes a right the short way. Google answers "email" with
// ".../auth/userinfo.email", and Microsoft may write the address of the service
// in front or leave it out.
func plainScope(scope string) string {
	s := strings.ToLower(scope)
	if i := strings.LastIndex(s, "/"); i >= 0 && strings.Contains(s, "://") {
		s = s[i+1:]
	}
	return strings.TrimPrefix(s, "userinfo.")
}

// checkGrant reports a token that can do more than the agent asked for.
func (c *Containment) checkGrant(event *core.SecurityEvent) {
	asked, ok := c.asked.Get(askKey(event))
	granted := core.DetailList(event, "scopes", " ")
	if !ok || strings.TrimSpace(asked) == "" || no(event, "success") {
		return
	}
	split := func(list string) []string { return strings.Fields(strings.ReplaceAll(list, ",", " ")) }
	known := map[string]bool{}
	for _, scope := range split(asked) {
		if known[plainScope(scope)] = true; strings.HasSuffix(strings.ToLower(scope), ".default") || len(known) > 1000 {
			return // "all that was agreed to before", or no list that a person made
		}
	}
	var more []string
	for i, scope := range split(granted) {
		if i >= 1000 {
			break
		}
		switch s := plainScope(scope); s {
		case "openid", "profile", "email", "offline_access": // servers add these themselves
		default:
			if !known[s] && len(more) < 20 {
				more = append(more, scope)
			}
		}
	}
	if len(more) == 0 {
		return
	}
	severity := core.SeverityHigh
	if no(event, "attestation_verified") {
		severity = core.SeverityCritical
	}
	c.raiseAlert(event, severity,
		"Agent Got More Rights Than It Asked For",
		fmt.Sprintf("Agent %q asked for %q for user %q and got a token that also allows %s. Take the token back and check the rules of the service that gave it.",
			getStringDetail(event, "agent_id"), truncate(asked, 200), getStringDetail(event, "user_id"), truncate(strings.Join(more, ", "), 300)),
		"token_scope_wider")
}
