package auth

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

// Somebody who holds an account removes its second factor, or talks the help
// desk into it. Most removals are a new phone, so what happens next counts.

const (
	factorReplacedIn  = 10 * time.Minute // a new phone is set up in one go
	factorAfterwards  = 24 * time.Hour   // how long a removal and a strange sign-in belong together
	factorActorWindow = time.Hour
	factorActorPeople = 3
	maxFactorWaiting  = 1000
)

var (
	factorWord   = regexp.MustCompile(`\b(mfa|2fa|two factor|multi ?factor|second factor|factors?|t?otp|authenticators?|authentication (method|phone)s?|sign ?in methods?|passkeys?|webauthn|fido2?|security (key|info)s?|strong authentication)\b`)
	factorGone   = regexp.MustCompile(`\b(remov|delet|reset|deactivat|disabl|suspend|unenrol|unregist|deregist|revok|clear)\w*`)
	factorAdded  = regexp.MustCompile(`\b(add|regist|enrol|activat|creat)\w*`)
	accountShut  = regexp.MustCompile(`^(account |user )?(disabl|deactivat|delet|suspend|offboard)\w*$`)
	wordBreaks   = strings.NewReplacer("_", " ", "-", " ", ".", " ", ":", " ", "/", " ")
	nobodyAtWork = regexp.MustCompile(`(?i)^(system|automatic|okta system|system@okta\.com|microsoft entra id|azure ad|keycloak)$`)
)

type factorPerson struct {
	name     string
	admin    bool
	shut     time.Time // when the account was disabled or deleted
	added    time.Time
	removed  time.Time
	by       string // how the removal is told later
	actor    string
	followed bool // the sign-in after it was reported
	strange  time.Time
	from     string // where that sign-in came from
	familiar bool   // and its country was a usual one
	waiting  *time.Timer
	tell     func()
}

type factorWatch struct {
	clock   *eventClock
	mu      sync.Mutex
	people  *lru.Cache[string, *factorPerson]
	actors  *lru.Cache[string, *factorActor]
	waiting map[*factorPerson]bool
	admins  map[string]bool // from the settings
	key     func(*core.SecurityEvent) string
}

type factorActor struct {
	since  time.Time
	people map[*factorPerson]bool
	told   int
}

func newFactorWatch(admins map[string]bool, key func(*core.SecurityEvent) string) *factorWatch {
	people, _ := lru.New[string, *factorPerson](50000)
	actors, _ := lru.New[string, *factorActor](5000)
	return &factorWatch{people: people, actors: actors, waiting: map[*factorPerson]bool{}, admins: admins, key: key}
}

func (w *factorWatch) person(event *core.SecurityEvent) *factorPerson {
	key := w.key(event)
	p, ok := w.people.Get(key)
	if !ok {
		p = &factorPerson{}
		w.people.Add(key, p)
	}
	for _, n := range []string{cmp.Or(getStringDetail(event, "user_id"), getStringDetail(event, "account_id")), getStringDetail(event, "username")} {
		if n != "" {
			p.admin = p.admin || w.admins[strings.ToLower(n)]
			p.name = n // the last one is the readable one
		}
	}
	return p
}

func (w *factorWatch) actor(key string) *factorActor {
	a, ok := w.actors.Get(key)
	if !ok || w.clock.since(a.since) > factorActorWindow {
		a = &factorActor{since: w.clock.now(), people: map[*factorPerson]bool{}}
		w.actors.Add(key, a)
	}
	return a
}

// factorChange reads whether a change took a second factor away or added one.
func factorChange(event *core.SecurityEvent) (removed, added bool) {
	if event.Type == "passkey_register" {
		return false, true
	}
	said := strings.ToLower(wordBreaks.Replace(truncate(getStringDetail(event, "mutation_type")+" "+getStringDetail(event, "action"), 300)))
	if !factorWord.MatchString(said) || strings.Contains(said, "password") {
		return false, false
	}
	removed = factorGone.MatchString(said)
	return removed, !removed && factorAdded.MatchString(said)
}

// changedBy tells who made a change: "" for the owner. known is false when the
// record names nobody or a service of the provider.
func changedBy(event *core.SecurityEvent) (by string, known bool) {
	by = cmp.Or(getStringDetail(event, "initiated_by"), getStringDetail(event, "actor"))
	actorID, userID, name := getStringDetail(event, "actor_id"), getStringDetail(event, "user_id"), getStringDetail(event, "username")
	if actorID != "" && userID != "" {
		if actorID == userID {
			return "", true
		}
		return cmp.Or(by, actorID), !nobodyAtWork.MatchString(by)
	}
	switch strings.ToLower(by) {
	case "":
		said := strings.ReplaceAll(getStringDetail(event, "method")+" "+getStringDetail(event, "reason"), "_", " ")
		if deskReset.MatchString(truncate(said, 500)) || strings.EqualFold(getStringDetail(event, "method"), "helpdesk") {
			return "the help desk", true
		}
		return "", false
	case "self", "user", "owner", strings.ToLower(userID), strings.ToLower(name):
		return "", true
	}
	if (!strings.Contains(by, "@") || !strings.Contains(name, "@")) && strings.EqualFold(shortName(by), shortName(name)) {
		return "", true
	}
	return by, !nobodyAtWork.MatchString(by)
}

// watchFactors follows changes to sign-in methods. It is true when the event was
// the removal of one.
func (f *Fortress) watchFactors(event *core.SecurityEvent) bool {
	w := f.factors
	removed, added := factorChange(event)
	shut := accountShut.MatchString(strings.ToLower(wordBreaks.Replace(truncate(getStringDetail(event, "mutation_type"), 100))))
	if !removed && !added && !shut || !worked(event) || getStringDetail(event, "user_id")+getStringDetail(event, "username") == "" {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.person(event)
	switch {
	case shut:
		p.shut = f.clock.now()
		return false
	case added:
		p.added = f.clock.now()
		if p.waiting != nil && p.waiting.Stop() {
			w.forget(p)
		}
		return false
	}
	w.judge(f, p, event)
	return true
}

// judge runs with the lock held.
func (w *factorWatch) judge(f *Fortress, p *factorPerson, event *core.SecurityEvent) {
	by, known := changedBy(event)
	recent := func(at time.Time, within time.Duration) bool { return !at.IsZero() && w.clock.since(at) < within }
	// One reset is often logged factor by factor.
	again := recent(p.removed, factorReplacedIn) && p.actor == by+strconv.FormatBool(known)
	p.removed, p.followed, p.actor = w.clock.now(), again && p.followed, by+strconv.FormatBool(known)
	p.by = cmp.Or(by, p.name)
	if !known {
		p.by = "somebody the log does not name"
	}
	if again {
		return
	}
	severity, why := core.SeverityLow, "The log does not say who did it. Ask the person whether they have a new phone."
	switch {
	case recent(p.shut, factorAfterwards):
		why = "The account was closed shortly before, and this belongs to it. Look again if somebody opens the account."
		known = false
	case by != "" && known:
		severity, why = core.SeverityMedium, fmt.Sprintf("%s did it. Callers who pretend to be an employee ask the help desk for this. Check that the person asked for it, and call them back on the number in your own directory.", by)
	case known && recent(p.strange, factorAfterwards):
		severity, why = core.SeverityHigh, fmt.Sprintf("The account itself did it, less than a day after a sign-in from %s, where this person never was before. Ask the person, and end all sessions if it was not them.", p.from)
		if p.familiar {
			severity = core.SeverityMedium
		}
		p.followed = true
	case known:
		why = "The account itself did it, and no new one followed. Ask the person to set up a new one."
	}
	if p.admin && known {
		severity = min(severity+1, core.SeverityHigh)
		why += " This is an administrator."
	}
	if known && by != "" {
		if told, many := w.byOne(core.HistoryKey(event, cmp.Or(getStringDetail(event, "actor_id"), by), ""), p); many {
			if told > 0 {
				w.raise(f, core.AboutActor(event), core.SeverityHigh, "One Person Removed The Second Factor Of Many",
					fmt.Sprintf("Within an hour, %s removed the sign-in methods of %d people, the last one %q. If this is not planned, somebody uses this administrator account. MITRE ATT&CK T1556.006, T1098.", by, told, p.name))
			}
			return
		}
	}
	about := event
	if !known || by != "" {
		about = core.WithoutProviderAccount(event) // the account lost its factor to somebody else
	}
	tell := func() {
		w.raise(f, about, severity, "Second Factor Removed",
			fmt.Sprintf("A second sign-in step of %q was removed or reset. %s MITRE ATT&CK T1556.006.", p.name, why))
	}
	// A person with a new phone does both from home. Anybody else can copy the
	// order, so from another address it is told at once.
	if known && by == "" && severity == core.SeverityLow && f.accounts.uses(f.person(event), event.SourceIP) {
		if recent(p.added, factorReplacedIn) {
			return
		}
		if len(w.waiting) < maxFactorWaiting {
			w.waiting[p], p.tell = true, tell
			p.waiting = time.AfterFunc(factorReplacedIn, func() {
				w.mu.Lock()
				defer w.mu.Unlock()
				if w.waiting[p] {
					w.forget(p)
					tell()
				}
			})
			return
		}
	}
	tell()
}

func (w *factorWatch) forget(p *factorPerson) {
	delete(w.waiting, p)
	p.waiting, p.tell = nil, nil
}

// stop tells what still waited, so that a restart does not lose it.
func (w *factorWatch) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for p := range w.waiting {
		tell := p.tell
		p.waiting.Stop()
		w.forget(p)
		tell()
	}
}

// byOne counts the people whose factors one account removed. told is the number
// for a new alert, or 0 when the running alert already covers it.
func (w *factorWatch) byOne(actor string, p *factorPerson) (told int, many bool) {
	a := w.actor(actor)
	if len(a.people) < 1000 {
		a.people[p] = true
	}
	n := len(a.people)
	if n < factorActorPeople {
		return 0, false
	}
	if core.WorthTelling(n, &a.told) {
		return n, true
	}
	return 0, true
}

// factorSignIn looks at a good sign-in from a network that is new for the person.
func (f *Fortress) factorSignIn(event *core.SecurityEvent, familiar bool) (told core.Severity) {
	w := f.factors
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.person(event)
	p.strange, p.from, p.familiar = f.clock.now(), event.SourceIP, familiar
	if p.removed.IsZero() || p.followed || f.clock.since(p.removed) > factorAfterwards {
		return core.SeverityInfo
	}
	p.followed = true
	if p.waiting != nil && p.waiting.Stop() {
		w.forget(p) // told here, with more
	}
	severity := core.SeverityHigh
	if familiar {
		severity = core.SeverityMedium
	}
	w.raise(f, event, severity, "New Address After The Second Factor Was Removed",
		fmt.Sprintf("%q signed in from %s, a network this person never used, less than a day after %s removed the second sign-in step. An account takeover looks like this. Call the person, end all sessions and set up the second step again. MITRE ATT&CK T1556.006, T1078.", p.name, event.SourceIP, p.by))
	return severity
}

// raise blocks nothing: the address is often the one of an administrator.
func (w *factorWatch) raise(f *Fortress, event *core.SecurityEvent, severity core.Severity, title, text string) {
	observed := *event
	observed.ObservationOnly = true
	f.raiseAlert(&observed, severity, title, text, "mfa_removed")
}

// watchAdmins remembers who got an administrator role.
func (f *Fortress) watchAdmins(event *core.SecurityEvent) {
	before, after := core.AdminRole(getStringDetail(event, "old_role")), core.EventAdminRole(event)
	if before == after || !worked(event) || getStringDetail(event, "user_id")+getStringDetail(event, "username") == "" {
		return
	}
	f.factors.mu.Lock()
	defer f.factors.mu.Unlock()
	f.factors.person(event).admin = after > core.NoAdmin
}
