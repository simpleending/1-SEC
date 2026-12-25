package auth

// Service accounts run programs. Nobody types their password, so a sign-in by
// hand from the internet means that somebody else holds it.

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// serviceName covers the usual ways to name an account for a program. A
	// "service desk" is people and does not match.
	serviceName = regexp.MustCompile(`(?i)^([\w.-]{1,64}\\)?(svc|srvacct|sa[-_]|service[-_.]?(account|acct|user)\b)|[-_.](svc|service[-_]?account)(@|$)|\.gserviceaccount\.com$`)
	serviceKind = regexp.MustCompile(`(?i)\b(service[ _-]?(account|principal)|serviceprincipal|serviceaccount|service|workload|non[ _-]?human|machine)\b`)
	// scriptedBrowser is a browser that a test program drives.
	scriptedBrowser = regexp.MustCompile(`(?i)headless|playwright|puppeteer|selenium|cypress|phantomjs`)
	secretRead      = regexp.MustCompile(`(?i)\b(list|get|read|describe|export|dump|download|access|retrieve|reveal|batch[_-]?get)[-_.:/ ]?(all[-_ ]?)?(secrets?|secret[_-]?(value|version)s?|credentials?|passwords?|access[_-]?keys?|api[_-]?keys?|parameters?[_-]?with[_-]?decryption)|\bsecrets?[-_.:/ ](list|read|get|export|access|download)|secretsmanager:|/v1/secret/`)
)

func serviceAccount(event *core.SecurityEvent, username string) bool {
	for _, key := range []string{"account_type", "identity_type", "user_type", "principal_type"} {
		if kind := getStringDetail(event, key); kind != "" {
			return serviceKind.MatchString(truncate(kind, 100))
		}
	}
	return len(username) <= 256 && serviceName.MatchString(username)
}

// byHand reports a sign-in that a person makes at a screen.
func byHand(event *core.SecurityEvent) bool {
	said := ""
	for _, key := range []string{"method", "logon_type", "login_type", "signin_type", "sign_in_type", "auth_flow", "session_type", "access_type", "interactive", "is_interactive"} {
		value := strings.ToLower(truncate(getStringDetail(event, key), 60))
		if key == "interactive" || key == "is_interactive" {
			if value == "true" {
				return true
			}
			if value == "false" {
				return false
			}
			continue
		}
		said += " " + value
	}
	said = strings.NewReplacer("-", "", "_", "").Replace(said)
	if strings.Contains(said, "noninteractive") {
		return false
	}
	if strings.Contains(said, "interactive") || strings.Contains(said, "console") {
		return true
	}
	if t := getStringDetail(event, "logon_type"); t == "2" || t == "10" || t == "11" {
		return true
	}
	agent := truncate(event.UserAgent, 300)
	return strings.HasPrefix(agent, "Mozilla/") && !scriptedBrowser.MatchString(agent) &&
		strings.Contains(strings.ToLower(truncate(getStringDetail(event, "auth_method"), 60)), "password")
}

// anonymised reports that the source says the address hides who is behind it.
func anonymised(event *core.SecurityEvent) bool {
	for _, key := range []string{"is_tor", "tor", "tor_exit", "anonymous_proxy", "is_anonymizer", "anonymizer", "is_anonymous", "is_proxy"} {
		if strings.EqualFold(getStringDetail(event, key), "true") {
			return true
		}
	}
	for _, key := range []string{"ip_type", "network_type", "asn_type", "risk_detail", "risk_type"} {
		value := strings.ToLower(truncate(getStringDetail(event, key), 100))
		if strings.Contains(value, "anonym") || value == "tor" || strings.Contains(value, "tor exit") {
			return true
		}
	}
	return false
}

// serviceWatch remembers service accounts that somebody signed in to by hand.
type serviceWatch struct {
	mu   sync.Mutex
	seen *lru.Cache[string, *handSignIn]
}

type handSignIn struct {
	at     time.Time
	from   string
	secret bool // the reading of secrets was reported
}

func newServiceWatch() *serviceWatch {
	seen, _ := lru.New[string, *handSignIn](4096)
	return &serviceWatch{seen: seen}
}

// add is true when this account and address were not reported within an hour.
func (w *serviceWatch) add(person, ip string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s, ok := w.seen.Get(person); ok && s.from == ip && time.Since(s.at) < time.Hour {
		return false
	}
	w.seen.Add(person, &handSignIn{at: time.Now(), from: ip})
	return true
}

// readsSecrets returns where the hand sign-in came from, once.
func (w *serviceWatch) readsSecrets(person string) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.seen.Get(person)
	if !ok || s.secret || time.Since(s.at) > time.Hour {
		return "", false
	}
	s.secret = true
	return s.from, true
}

// checkServiceSignIn judges a good sign-in. known says that the account signed
// in from this address before.
func (f *Fortress) checkServiceSignIn(event *core.SecurityEvent, username string, known bool) {
	ip := event.SourceIP
	if ip == "" || !worked(event) || !serviceAccount(event, username) || !byHand(event) {
		return
	}
	hidden, outside := anonymised(event), onInternet(ip)
	severity, from := core.SeverityHigh, "the internet address "+ip
	switch {
	case hidden:
		from = "an address that hides who is behind it (" + ip + ")"
	case !outside:
		severity, from = core.SeverityLow, "the inside address "+ip
	case known:
		severity = core.SeverityMedium
	}
	person := core.HistoryKey(event, username, "")
	if severity == core.SeverityLow {
		if !f.services.add("inside "+person, ip) {
			return
		}
	} else if !f.services.add(person, ip) {
		return
	}
	f.raiseAlert(event, severity,
		"Service Account Signed In By Hand",
		fmt.Sprintf("The service account %q was signed in to interactively from %s. Programs use these accounts, not people. Change its password or key now and check what was done with it. MITRE ATT&CK T1078.", truncate(username, 100), from),
		"service_account_signin")
}

// checkServiceSecrets reports the next step: the same account reads secrets.
func (f *Fortress) checkServiceSecrets(event *core.SecurityEvent) {
	action := truncate(getStringDetail(event, "action"), 300)
	username := getStringDetail(event, "username")
	if username == "" || action == "" || !secretRead.MatchString(action) {
		return
	}
	from, ok := f.services.readsSecrets(core.HistoryKey(event, username, ""))
	if !ok {
		return
	}
	f.raiseAlert(event, core.SeverityCritical,
		"Service Account Reads Secrets After A Sign-in By Hand",
		fmt.Sprintf("After a sign-in by hand from %s, the service account %q asked for stored secrets (%s). Replace every secret it can read, starting with the ones it listed. MITRE ATT&CK T1555.006, T1078.", from, truncate(username, 100), truncate(action, 100)),
		"service_account_signin")
}

// actionKind makes two calls for different records one kind of action:
// "GET /files/41" and "GET /files/42" are the same work.
var (
	actionRecord = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b[0-9a-f]*\d[0-9a-f]{11,}\b`)
	actionNumber = regexp.MustCompile(`([/=#])\d+\b`)
)

func actionKind(action string) string {
	action, _, _ = strings.Cut(truncate(action, 300), "?")
	return actionNumber.ReplaceAllString(actionRecord.ReplaceAllString(action, "#"), "$1#")
}
