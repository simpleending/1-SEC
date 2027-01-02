package auth

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

// The sign-in service knows things that no log line of ours can show, such as a
// password from a public leak. Its collectors send them as provider_warning.

type providerWarning struct {
	severity core.Severity
	title    string
	text     string // after "the sign-in service reports for <name>: "
}

var providerWarnings = map[string]providerWarning{
	"leaked_password": {core.SeverityMedium, "A Leaked Password Was Used",
		"the password used at this sign-in is known from a public leak. Let the person choose a new one and check that a second factor is on. MITRE ATT&CK T1078."},
	"attacker_in_the_middle": {core.SeverityHigh, "A Sign-in Went Through An Attacker",
		"the person signed in through a fake page that passes everything on, so the session is in other hands, also with a second factor. End all sessions and set a new password. Then look at the mail rules and the sign-in methods. MITRE ATT&CK T1557."},
	"stolen_token": {core.SeverityMedium, "A Session Looks Stolen",
		"the session has unusual marks, as if somebody uses it at another place. This finding can be wrong. Ask the person, and end all sessions if nobody can explain it. MITRE ATT&CK T1550.004."},
	"listed_address": {core.SeverityLow, "Request From An Address On A Bad List",
		"a request came from an address that is known for attacks. Look for a sign-in that worked from it. MITRE ATT&CK T1110."},
	"risky_user": {core.SeverityMedium, "The Sign-in Service Calls This Person Risky",
		"the risk of this account went up. Look at its latest sign-ins and ask the person. MITRE ATT&CK T1078."},
	"reported_by_person": {core.SeverityHigh, "A Person Reports A Sign-in That Was Not Theirs",
		"the person pressed the button for activity they do not recognise. End all sessions, reset the password and check the sign-in methods. MITRE ATT&CK T1078."},
	"impersonation": {core.SeverityMedium, "Somebody Works As Another Person",
		"a support or administrator session in the name of somebody else has started. Check that it was asked for. MITRE ATT&CK T1078."},
	"log_turned_off": {core.SeverityMedium, "The Sign-in Service No Longer Keeps Its Log",
		"without the log nobody sees what happens next. Turn it on again and ask who did it. MITRE ATT&CK T1685.002."},
	"api_token_created": {core.SeverityLow, "New Key For The Sign-in Service",
		"a new key gives programs access to the sign-in service. Check who needs it. MITRE ATT&CK T1098.001."},
	"identity_provider_added": {core.SeverityMedium, "Another Sign-in Service Was Connected",
		"from now on a second service can vouch for your people. An attacker with administrator rights uses this to sign in as anybody. Check that it was planned. MITRE ATT&CK T1484.002."},
}

// takeoverSteps are what somebody does with an administrator account they stole.
var takeoverSteps = []string{"api_token_created", "identity_provider_added", "impersonation", "log_turned_off"}

type onceWatch struct {
	clock *eventClock
	mu    sync.Mutex
	told  *lru.Cache[string, time.Time]
}

func newOnceWatch() *onceWatch {
	told, _ := lru.New[string, time.Time](20000)
	return &onceWatch{told: told}
}

// first is true once a day for each key.
func (w *onceWatch) first(key string) bool { return w.firstIn(24*time.Hour, key) }

func (w *onceWatch) firstIn(pause time.Duration, key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if at, ok := w.told.Get(key); ok && w.clock.since(at) < pause {
		return false
	}
	w.told.Add(key, w.clock.now())
	return true
}

func (f *Fortress) handleProviderWarning(event *core.SecurityEvent) {
	kind := getStringDetail(event, "warning")
	w, known := providerWarnings[kind]
	if !known {
		w = providerWarning{core.SeverityMedium, "Warning From The Sign-in Service", "it gives no more than this. Look at its own log."}
	}
	name := cmp.Or(getStringDetail(event, "username"), getStringDetail(event, "user_id"))
	who := cmp.Or(name, event.SourceIP, "an unnamed account")
	subject := core.HistoryKey(event, who, "")
	if name != "" {
		subject = f.person(event)
	}
	severity := w.severity
	if kind == "risky_user" {
		switch strings.ToLower(getStringDetail(event, "risk_level")) {
		case "high":
			severity = core.SeverityHigh
		case "low":
			severity = core.SeverityLow
		case "none":
			return
		}
	}
	if kind == "stolen_token" && strings.EqualFold(getStringDetail(event, "risk_level"), "high") {
		severity = core.SeverityHigh
	}
	text, numbers, _ := strings.Cut(w.text, " MITRE ATT&CK ")
	inWrongHands := slices.Contains([]string{"risky_user", "reported_by_person", "attacker_in_the_middle", "stolen_token"}, kind)
	if slices.Contains(takeoverSteps, kind) {
		if from := f.factors.strangeSignIn(event); from != "" {
			severity, inWrongHands = core.SeverityHigh, true
			text += fmt.Sprintf(" Less than a day before, this account signed in from %s, a network it never used.", from)
		}
	}
	key := kind + " " + severity.String() + " " + subject
	if kind == "listed_address" {
		key = kind + " " + core.HistoryKey(event, core.AddressKey(event.SourceIP), "")
	}
	if slices.Contains(takeoverSteps, kind) {
		key += " " + getStringDetail(event, "target_name") + f.clock.now().Format(time.RFC3339) // each one counts
	}
	if !f.once.first(key) {
		return
	}
	if reason := getStringDetail(event, "reason"); reason != "" {
		text += fmt.Sprintf(" The service gives this reason: %q.", truncate(reason, 200))
	}
	if target := getStringDetail(event, "target_name"); target != "" {
		who = fmt.Sprintf("%s, about %q", who, truncate(target, 100))
	}
	observed := *event // the address may belong to the victim
	if !inWrongHands {
		observed = *core.WithoutProviderAccount(event)
	}
	observed.ObservationOnly = true
	// The numbers come last: that is where they are read from.
	f.raiseAlert(&observed, severity, w.title, fmt.Sprintf("The sign-in service reports for %s: %s MITRE ATT&CK %s", who, text, numbers), "provider_warning")
}

// strangeSignIn returns where the account signed in from within the last day,
// when it never used that network before.
func (w *factorWatch) strangeSignIn(event *core.SecurityEvent) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if p := w.person(event); !p.strange.IsZero() && w.clock.since(p.strange) < factorAfterwards {
		return p.from
	}
	return ""
}

// checkRiskySignIn passes on what the service itself thinks of a good sign-in.
func (f *Fortress) checkRiskySignIn(event *core.SecurityEvent, username string, stranger bool) {
	if !strings.EqualFold(getStringDetail(event, "risk_level"), "high") || username == "" {
		return
	}
	if kind := getStringDetail(event, "warning"); kind == "attacker_in_the_middle" || kind == "stolen_token" {
		return // the warning says why it is risky
	}
	severity, more := core.SeverityMedium, ""
	if stranger {
		severity, more = core.SeverityHigh, " The person never used this network before."
	}
	if !f.once.first("risky sign-in " + severity.String() + " " + f.person(event)) {
		return
	}
	observed := *event
	observed.ObservationOnly = true
	f.raiseAlert(&observed, severity, "The Sign-in Service Calls This Sign-in Risky",
		fmt.Sprintf("%q signed in from %s, and the service gave this sign-in its highest risk level.%s Ask the person, and end the session if it was not them. MITRE ATT&CK T1078.", username, event.SourceIP, more),
		"risky_sign_in")
}

// checkLegacyClient reports a sign-in with an old mail protocol. Printers and old
// programs use them, so each account and protocol is told once.
func (f *Fortress) checkLegacyClient(event *core.SecurityEvent, username string) {
	client := getStringDetail(event, "client_app")
	if username == "" || !core.LegacySignInClient(client) ||
		!f.once.firstIn(30*24*time.Hour, "legacy "+strings.ToLower(client)+" "+f.person(event)) {
		return
	}
	observed := *event
	observed.ObservationOnly = true
	f.raiseAlert(&observed, core.SeverityMedium, "Sign-in With An Old Protocol",
		fmt.Sprintf("%q signed in from %s with %q. This way of signing in cannot ask for a second factor, so a guessed password is enough. If a printer or an old program needs it, limit it to this account and its address. If not, block old protocols at the sign-in service. MITRE ATT&CK T1078.", username, cmp.Or(event.SourceIP, "an unknown address"), client),
		"legacy_sign_in")
}

var ntlmOne = regexp.MustCompile(`(?i)^ntlm ?v1\b`)

// checkOldNTLM reports the first version of NTLM, whose answers can be turned
// back into the password hash. A session without a name always uses it.
func (f *Fortress) checkOldNTLM(event *core.SecurityEvent, username string) {
	version := cmp.Or(getStringDetail(event, "lm_package"), getStringDetail(event, "auth_protocol"))
	if username == "" || strings.EqualFold(username, "ANONYMOUS LOGON") || !ntlmOne.MatchString(version) ||
		!f.once.first("ntlmv1 "+f.person(event)) {
		return
	}
	observed := *event
	observed.ObservationOnly = true
	f.raiseAlert(&observed, core.SeverityLow, "Sign-in With NTLM Version 1",
		fmt.Sprintf("%q signed in from %s with the first version of NTLM. Whoever records it can work out the password hash. Find the old device or program, then refuse LM and NTLMv1 on this computer. MITRE ATT&CK T1557, T1110.002.", username, cmp.Or(event.SourceIP, "an unknown address")),
		"ntlmv1_sign_in")
}

var refusedPhish = regexp.MustCompile(`(?i)\bphish\w*`)

// checkRefusedPhish reports that a phishing-safe method stopped a false page. The
// password typed there is known to the attacker all the same.
func (f *Fortress) checkRefusedPhish(event *core.SecurityEvent) {
	if worked(event) || !refusedPhish.MatchString(truncate(getStringDetail(event, "reason"), 300)) {
		return
	}
	name, person := getStringDetail(event, "username"), f.person(event)
	if name == "" || nobodyAtWork.MatchString(name) {
		name = "a person the log does not name"
	}
	if !f.once.first("phish " + person + " " + core.AddressKey(event.SourceIP)) {
		return
	}
	observed := *event
	observed.ObservationOnly = true
	f.raiseAlert(&observed, core.SeverityHigh, "A Fake Sign-in Page Was Refused",
		fmt.Sprintf("The sign-in method of %s refused to work on a page that is not the real one (%q, from %s). Somebody sent your people a false sign-in page. Find the message, warn the others, and change a password that was typed there. MITRE ATT&CK T1566.002, T1557.", name, truncate(getStringDetail(event, "reason"), 200), event.SourceIP),
		"phishing_site_refused")
}

const (
	pushRefusals = 5
	maxPushes    = 50
)

// pushWatch keeps the sign-in requests on the phone that a person refused or let
// pass within the last hour.
type pushWatch struct {
	clock  *eventClock
	mu     sync.Mutex
	people *lru.Cache[string, []refusedPush]
}

type refusedPush struct {
	at   time.Time
	from string
	said bool // the person pressed "no"
}

func newPushWatch() *pushWatch {
	people, _ := lru.New[string, []refusedPush](20000)
	return &pushWatch{people: people}
}

var pressedNo = regexp.MustCompile(`(?i)\b(reject|den(y|ied)|declin|refus|fraud|not me|invalid_credentials)\w*`)

func isPush(method string) bool { return strings.Contains(strings.ToLower(method), "push") }

func (w *pushWatch) refused(person, ip, reason string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	pushes, _ := w.people.Get(person)
	if n := len(pushes); n > 0 && w.clock.since(pushes[n-1].at) < 3*time.Second {
		return // two records of one answer
	}
	pushes = append(pushes, refusedPush{w.clock.now(), core.AddressKey(ip), pressedNo.MatchString(truncate(reason, 200))})
	w.people.Add(person, pushes[max(0, len(pushes)-maxPushes):])
}

// approved returns how many requests were refused in the hour before, how many
// with a clear "no", and whether one came from this address. It forgets them.
func (w *pushWatch) approved(person, ip string) (refused, no int, same bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	pushes, ok := w.people.Get(person)
	if !ok {
		return 0, 0, false
	}
	for _, p := range pushes {
		if w.clock.since(p.at) > time.Hour {
			continue
		}
		refused++
		if p.said {
			no++
		}
		same = same || p.from == core.AddressKey(ip)
	}
	if refused >= pushRefusals {
		w.people.Remove(person)
	}
	return refused, no, same
}

// checkPushApproved reports a person who gave in after many requests. Their own
// sign-in from a usual place does not count, unless the requests came from there.
func (f *Fortress) checkPushApproved(event *core.SecurityEvent, username string) {
	person := f.person(event)
	known := f.accounts.uses(person, event.SourceIP)
	refused, no, same := f.pushes.approved(person, event.SourceIP)
	if username == "" || refused < pushRefusals || known && !same {
		return
	}
	severity, why := core.SeverityCritical, "An attacker who knows the password sends them until the person gives in. End all sessions and change the password now."
	if known && no == 0 {
		severity, why = core.SeverityMedium, "They came from an address this person uses, and nobody pressed no, so it can also be a slow phone. Ask the person."
	}
	observed := *event
	observed.ObservationOnly = true
	f.raiseAlert(&observed, severity, "Sign-in Approved After Many Refusals",
		fmt.Sprintf("%q refused or ignored %d sign-in requests on the phone within an hour and then approved one, for a sign-in from %s. %s MITRE ATT&CK T1621.", username, refused, cmp.Or(event.SourceIP, "an unknown address"), why),
		"mfa_fatigue_approved")
}
