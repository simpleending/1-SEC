package cloudposture

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	manySecrets = 20  // different secrets within an hour
	manyObjects = 100 // different stored files within an hour
	manyClones  = 25  // different repositories within an hour
	manyQuotas  = 5   // questions about the limits of an account
	soonDeleted = 14  // days
)

var (
	sessionName = regexp.MustCompile(`(?i)(\bassumed-role/[^/\s]+)/\S*`)
	personKey   = regexp.MustCompile(`(?i)\bassumed-role/|^AROA|\bgserviceaccount\.com$`)
	robotName   = regexp.MustCompile(`(?i)(^|[\W_])(bot|ci|svc|service|backup|mirror|sync|runner|build)([\W_]|$)`)

	wholeStore   = regexp.MustCompile(`(?i)"?Prefix"?\s*:\s*""`)
	storeDays    = regexp.MustCompile(`(?i)(?:"?Days"?\s*:\s*"?|\b(?:delete|expire)\s+(?:all\s+)?(?:objects?|files?)\s+after\s+)(\d{1,3})\b`)
	narrowRule   = regexp.MustCompile(`(?i)"?Prefix"?\s*:\s*"[^"]|"?Tags?"?\s*:\s*[\[{]|ObjectSize(Greater|Less)Than|\b(prefix|tag)(ed)?\s+[\w"'/-]`)
	shortLived   = regexp.MustCompile(`(?i)(^|[\W_])(te?mp|scratch|cache|logs?|builds?|artifacts?|staging|test|dev)([\W_]|$)`)
	keepsMachine = regexp.MustCompile(`(?i)disableApiTermination"?\s*[=:]\s*"?true`)

	domainTrust   = regexp.MustCompile(`(?i)^set (domain authentication|federation settings on domain)$`)
	appRights     = regexp.MustCompile(`(?i)\b(app role assignment|consent to application|delegated permission grant)\b`)
	masterRights  = regexp.MustCompile(`(?i)\b(full_access_as_app|(RoleManagement|AppRoleAssignment|Application|Directory)\.ReadWrite\.(Directory|All))\b`)
	mailRights    = regexp.MustCompile(`\bMail\.(Read|ReadWrite|Send)\b`)
	startsProgram = regexp.MustCompile(`(?i)\.(exe|bat|cmd|ps1|vbs|js|msi|dll|scr)\b|\bscheduled\s*task\b|\bstartup\s*script\b`)
	defaultPolicy = regexp.MustCompile(`(?i)\bdefault domain (controllers )?policy\b`)
	ownAccount    = regexp.MustCompile(`(?i)\borgani[sz]ation(al)?[\s-]+(member|account)\b|\bsame organi[sz]ation\b`)
)

// cloudUser names who acted, without the part of a role that the caller chooses.
func cloudUser(event *core.SecurityEvent) string {
	for _, key := range []string{"user", "username", "principal_id", "account_id"} {
		if user := getStringDetail(event, key); user != "" {
			return sessionName.ReplaceAllString(user, "$1")
		}
	}
	return ""
}

func publicAddress(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Unmap().IsGlobalUnicast() && !a.Unmap().IsPrivate()
}

// pathWatch follows the order in which a stolen key is used: whose key is it,
// what is there, and then take it.
type pathWatch struct {
	mu      sync.Mutex
	steps   *lru.Cache[string, *pathSteps]
	secrets *core.ManyWatch
	objects *core.ManyWatch
	clones  *core.ManyWatch
	traces  *core.ManyWatch
	quotas  *core.ManyWatch

	points, snapshots, keys, decrypts *core.ManyWatch
}

type pathSteps struct{ asked, listed, graphics time.Time }

func newPathWatch() *pathWatch {
	steps, _ := lru.New[string, *pathSteps](4096)
	return &pathWatch{
		steps:   steps,
		secrets: core.NewManyWatch(manySecrets, time.Hour, true),
		objects: core.NewManyWatch(manyObjects, time.Hour, true),
		clones:  core.NewManyWatch(manyClones, time.Hour, true),
		traces:  core.NewManyWatch(1, 24*time.Hour, false),
		quotas:  core.NewManyWatch(manyQuotas, time.Hour, false),

		points:    core.NewManyWatch(manyPoints, time.Hour, true),
		snapshots: core.NewManyWatch(manySnapshots, time.Hour, true),
		keys:      core.NewManyWatch(manyKeys, time.Hour, false),
		decrypts:  core.NewManyWatch(manyDecrypts, time.Hour, true),
	}
}

// step notes one action and returns which came before it within a day.
func (w *pathWatch) step(user, action string) (asked, listed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.steps.Get(user)
	if !ok {
		s = &pathSteps{}
		w.steps.Add(user, s)
	}
	switch action {
	case "getcalleridentity":
		s.asked = time.Now()
	case "listbuckets", "listsecrets", "describeparameters":
		s.listed = time.Now()
	}
	return time.Since(s.asked) < 24*time.Hour, time.Since(s.listed) < 24*time.Hour
}

// graphicsNow is true once an hour.
func (w *pathWatch) graphicsNow(user string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.steps.Get(user)
	if !ok {
		s = &pathSteps{}
		w.steps.Add(user, s)
	}
	if time.Since(s.graphics) < time.Hour {
		return false
	}
	s.graphics = time.Now()
	return true
}

var (
	wormRepository = regexp.MustCompile(`(?i)(^|[/\s"])sha[i1]-?hulud([-\s:]*(migration|the\s+(second|continued)[\w\s]*))?($|["\s.,])`)
	keyFinder      = regexp.MustCompile(`(?i)\b(trufflehog|gitleaks|keyhacks)\b`)
)

// checkThiefTraces reports two marks that tools for theft leave in a log: the
// repository in which the Shai-Hulud worm publishes what it found, and a program
// that finds keys in files and then tries them.
func (m *Manager) checkThiefTraces(event *core.SecurityEvent, whole, user, resource string) {
	about := resource + "\n" + event.Summary
	for _, key := range []string{"description", "annotations", "tags", "message", "content", "new_value"} {
		if value, ok := event.Details[key]; ok {
			text, isText := value.(string)
			if !isText {
				data, _ := json.Marshal(value)
				text = string(data)
			}
			about += "\n" + truncate(text, core.ShortText)
		}
	}
	if (whole == "repo.create" || whole == "repo.rename" || whole == "repo.access") && wormRepository.MatchString(about) && m.path.traces.Add("worm "+user, resource) {
		m.raiseAlert(event, core.SeverityCritical, "Known Package Worm Publishes Stolen Keys",
			fmt.Sprintf("The account %s created %q. The Shai-Hulud worm makes a repository with this name and puts the keys it found on a computer into it. Delete the repository, replace every key of this person and of the builds, and check the packages this account publishes. MITRE ATT&CK T1567.001, T1195.002.", user, resource),
			"package_worm")
	}
	if tool := keyFinder.FindString(event.UserAgent); tool != "" && m.path.traces.Add("key "+user, strings.ToLower(tool)) {
		m.observe(event, core.SeverityHigh, "A Found Key Is Being Tried",
			fmt.Sprintf("%s used the key of %s from %s. This program searches files for keys and then checks which of them work. If it is not your own search, somebody else holds this key: replace it. MITRE ATT&CK T1552.001, T1078.004.", tool, user, event.SourceIP),
			"found_key_tried")
	}
}

func (m *Manager) checkPath(event *core.SecurityEvent, whole, short, user, resource string) {
	m.checkThiefTraces(event, whole, user, resource)
	if user == "" {
		return
	}
	asked, listed := m.path.step(user, short)
	item := resource
	if short == "getobject" {
		item += objectName(event)
	}
	switch {
	case readsSecret[short] && m.path.secrets.Add(user, item):
		severity, why := core.SeverityMedium, "Programs read the few secrets they need."
		switch {
		case asked && listed:
			severity, why = core.SeverityHigh, "First it asked whose key it holds and what there is. The owner of a key knows that."
		case personKey.MatchString(user) || !listed:
			severity = core.SeverityLow // tools that copy secrets into a cluster do this
		}
		m.observe(event, severity, "Many Cloud Secrets Read",
			fmt.Sprintf("Within an hour %s read %d different secrets from %s. %s If nobody can explain it, stop this account and replace every secret it could read. MITRE ATT&CK T1555.006.", user, manySecrets, event.SourceIP, why),
			"cloud_secrets_read")
	case short == "getobject" && asked && listed && publicAddress(event.SourceIP) && m.path.objects.Add(user, item):
		m.observe(event, core.SeverityHigh, "Stored Files Taken With A New Key",
			fmt.Sprintf("From %s, %s asked whose key it holds, listed all storage and then read %d different files within an hour, the last one %s. The owner of a key knows whose it is. Stop this account and replace its keys. MITRE ATT&CK T1530.", event.SourceIP, user, manyObjects, resource),
			"cloud_files_taken")
	case whole == "git.clone" && m.path.clones.Add(user, resource):
		severity := core.SeverityMedium
		if robotName.MatchString(user) {
			severity = core.SeverityLow
		}
		m.observe(event, severity, "Many Code Repositories Copied",
			fmt.Sprintf("Within an hour %s copied %d different repositories to %s. Ask this person. People need a few, and a stolen account takes them all. MITRE ATT&CK T1213.003.", user, manyClones, event.SourceIP),
			"code_repositories_copied")
	case short == "getservicequota" || short == "listservicequotas":
		m.path.quotas.Add(user, resource+getStringDetail(event, "region")+getStringDetail(event, "content"))
	}
}

func objectName(event *core.SecurityEvent) string {
	for _, key := range []string{"requestParameters", "request_parameters", "request"} {
		if request, ok := event.Details[key].(map[string]any); ok {
			if name, ok := request["key"].(string); ok {
				return "/" + name
			}
		}
	}
	return ""
}

// checkTrust reports changes that let somebody in again later.
func (m *Manager) checkTrust(event *core.SecurityEvent, whole, short, user, resource string, what func() string) {
	before, after := getStringDetail(event, "old_value"), getStringDetail(event, "new_value")
	switch {
	case domainTrust.MatchString(whole):
		severity := core.SeverityMedium
		if strings.Contains(strings.ToLower(after), "federated") && !strings.Contains(strings.ToLower(before), "federated") {
			severity = core.SeverityHigh
		}
		m.observe(event, severity, "Another Server May Now Vouch For Your Staff",
			fmt.Sprintf("%s changed who checks the sign-ins of %s to %q. Whoever owns that server can sign in as anyone, without a password. Undo it unless your identity team planned it. MITRE ATT&CK T1484.002.", user, resource, truncateText(after)),
			"sign_in_trust_changed")
	case appRights.MatchString(whole):
		severity := core.SeverityInfo
		if text := what(); masterRights.MatchString(text) {
			severity = core.SeverityHigh
		} else if mailRights.MatchString(text) {
			severity = core.SeverityMedium
		}
		if severity > core.SeverityInfo {
			m.observe(event, severity, "App Got Rights Over Everyone's Data",
				fmt.Sprintf("%s gave %s the right %q. The app needs no person to use it, and a password change does not stop it. Remove it unless you know this app. MITRE ATT&CK T1098.003.", user, resource, truncateText(after)),
				"app_rights_granted")
		}
	case short == "putbucketlifecycle" || short == "putbucketlifecycleconfiguration":
		// After a rewrite the replaced versions are the way back.
		rewrote := m.accounts.rewrites.Full(user)
		days, found := wholeExpiry(map[string]any(event.Details), 0, rewrote)
		if !found { // words instead of rules
			text := unescaped(what())
			if match := storeDays.FindStringSubmatch(text); match != nil && (wholeStore.MatchString(text) || !narrowRule.MatchString(text)) {
				days = atoi(match[1])
			}
		}
		if days == 0 || days > soonDeleted {
			return
		}
		severity := core.SeverityMedium
		if shortLived.MatchString(resource) {
			severity = core.SeverityLow
		}
		if rewrote {
			severity = core.SeverityCritical
		}
		m.observe(event, severity, "Everything In A Storage Will Be Deleted Soon",
			fmt.Sprintf("%s set a rule that deletes every file or its earlier versions in %s after %d days. Extortion groups do this to put a date on their demand. Remove the rule if it was not planned. MITRE ATT&CK T1485.", user, resource, days),
			"cloud_deletion_planned")
	case strings.EqualFold(getStringDetail(event, "resource_type"), "groupPolicyContainer") && startsProgram.MatchString(after):
		severity := core.SeverityMedium
		if defaultPolicy.MatchString(resource) {
			severity = core.SeverityHigh
		}
		m.observe(event, severity, "Program Added To A Policy For All Computers",
			fmt.Sprintf("%s changed %q. Every computer that follows this policy will run: %q. Encrypting programs are spread this way. MITRE ATT&CK T1484.001.", user, resource, truncateText(after)),
			"group_policy_program")
	}
}

func truncateText(text string) string {
	if len(text) > 200 {
		return strings.ToValidUTF8(text[:200], "") + "..."
	}
	return text
}

func atoi(digits string) (n int) {
	for _, d := range digits {
		n = n*10 + int(d-'0')
	}
	return n
}

// observe reports without blocking the sender, which may be the company's own.
func (m *Manager) observe(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	observed := *event
	observed.ObservationOnly = true
	m.raiseAlert(&observed, severity, title, description, alertType)
}
