package cloudposture

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// What cloud audit logs call the actions that an intruder needs. The names are
// in lower case and come from the logs of AWS, Azure and Google Cloud.
var recordingStops = map[string]bool{
	"stoplogging": true, "deletetrail": true, "deleteeventdatastore": true,
	"deletedetector": true, "stopmonitoringmembers": true, "disassociatefromadministratoraccount": true, "disassociatefrommasteraccount": true,
	"deleteflowlogs": true, "stopconfigurationrecorder": true, "deleteconfigurationrecorder": true, "deletedeliverychannel": true,
	"disablesecurityhub": true, "deletesink": true,
	"microsoft.insights/diagnosticsettings/delete": true, "microsoft.network/networkwatchers/flowlogs/delete": true,
	"microsoft.operationalinsights/workspaces/delete": true, "microsoft.security/pricings/delete": true,
}

var rightsGrants = map[string]bool{
	"attachuserpolicy": true, "attachrolepolicy": true, "attachgrouppolicy": true,
	"putuserpolicy": true, "putrolepolicy": true, "putgrouppolicy": true, "createpolicyversion": true,
	"microsoft.authorization/roleassignments/write": true, "setiampolicy": true,
}

var bucketPolicies = map[string]bool{
	"putbucketpolicy": true, "putbucketacl": true, "putobjectacl": true, "setiampermissions": true, "setiampolicy": true,
}

var diskShares = map[string]bool{
	"modifysnapshotattribute": true, "modifydbsnapshotattribute": true, "modifydbclustersnapshotattribute": true, "modifyimageattribute": true,
}

var machineStarts = map[string]bool{
	"runinstances": true, "requestspotinstances": true, "requestspotfleet": true, "createfleet": true,
	"microsoft.compute/virtualmachines/write": true, "compute.instances.insert": true,
}

var (
	allRights = regexp.MustCompile(`(?i)policy/(AdministratorAccess|IAMFullAccess)\b|roles/(owner|iam\.securityAdmin)\b|8e3af657-a8ff-443c-a75c-2fe8c4bcb635|18d7d88d-d35e-4fb5-a5c3-7773c20a72d9|"?role(definition)?(name)?"?\s*[:=]\s*"?(owner|user access administrator)\b`)
	forAnyone = regexp.MustCompile(`(?i)"?Principal"?\s*:\s*(\[\s*)?(\{\s*"?AWS"?\s*:\s*(\[\s*)?)?"\*"|groups/global/(AllUsers|AuthenticatedUsers)|\bpublic-read(-write)?\b|"?\ballUsers\b|\ballAuthenticatedUsers\b`)
	addsShare = regexp.MustCompile(`(?i)(\b|_)add(\b|_)|valuesToAdd`)
	anyoneAdd = regexp.MustCompile(`(?i)"?(group|valuesToAdd)"?\s*:?\s*\[?\s*"?all\b`)
	coinMiner = regexp.MustCompile(`(?i)stratum\+(tcp|ssl)|\bxmrig\b|\b(crypto)?-?miner\b|\b(monero|ethminer|nicehash|nanopool|minexmr|supportxmr|moneroocean)\b|\bpool\.[a-z0-9.-]+:\d{4,5}\b`)
)

// wholeAccount is a resource whose roles reach everything inside it.
var wholeAccount = regexp.MustCompile(`(?i)/providers/microsoft\.authorization/roleassignments/|^(projects|folders|organizations)/[^/]+$`)

const manyRegions = 5

// regionWatch notices one account that starts machines all over the world.
type regionWatch struct {
	mu   sync.Mutex
	used *lru.Cache[string, *regionUse]
}

type regionUse struct {
	since   time.Time
	regions map[string]bool
}

func newRegionWatch() *regionWatch {
	used, _ := lru.New[string, *regionUse](4096)
	return &regionWatch{used: used}
}

func (w *regionWatch) record(user, region string) bool {
	if user == "" || region == "" {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	u, ok := w.used.Get(user)
	if !ok || time.Since(u.since) > time.Hour {
		u = &regionUse{since: time.Now(), regions: map[string]bool{}}
		w.used.Add(user, u)
	}
	if u.regions[region] || len(u.regions) >= manyRegions {
		return false
	}
	u.regions[region] = true
	return len(u.regions) == manyRegions
}

// actionNames gives the whole name and its last part: "stoplogging" for
// "cloudtrail:StopLogging" and "deletesink" for
// "google.logging.v2.ConfigServiceV2.DeleteSink".
func actionNames(event *core.SecurityEvent) (whole, short string) {
	for _, key := range []string{"action", "event_name", "operation", "change_type"} {
		if whole = strings.ToLower(strings.TrimSpace(getStringDetail(event, key))); whole != "" {
			break
		}
	}
	return whole, whole[strings.LastIndexAny(whole, ".:/")+1:]
}

// checkCloudAction reads one line of a cloud audit log.
func (m *Manager) checkCloudAction(event *core.SecurityEvent) {
	whole, short := actionNames(event)
	if whole == "" || refused(event) {
		return
	}
	is := func(names map[string]bool) bool { return names[whole] || names[short] }
	user, resource := cloudUser(event), getStringDetail(event, "resource")
	what := sync.OnceValue(func() string {
		data, _ := json.Marshal(event.Details)
		return string(data)
	})
	m.checkTakeover(event, whole, short, what)
	m.checkPath(event, whole, short, user, resource)
	m.checkTrust(event, whole, short, user, resource, what)
	m.checkKeysAndBackups(event, whole, short, user, resource, what)
	m.checkRoleTrust(event, whole, short, user, resource)
	report := func(severity core.Severity, title, why, kind string) {
		m.raiseAlert(event, severity, title, fmt.Sprintf("%s ran %s on %s. %s", user, whole, cmp.Or(resource, getStringDetail(event, "service"), "the account"), why), kind)
	}

	if is(recordingStops) {
		report(core.SeverityHigh, "Cloud Recording Or Detection Turned Off",
			"Intruders do this first, so that nobody sees the next steps. Turn it on again and check this account. MITRE ATT&CK T1685.002.", "cloud_logging_stopped")
	}
	if is(rightsGrants) && (allRights.MatchString(what()) || allowsEverything(getStringDetail(event, "policy_document"))) {
		report(core.SeverityHigh, "Full Cloud Rights Granted",
			"The receiver can now do everything in this account. Confirm it with the person who runs the account. MITRE ATT&CK T1098.", "cloud_admin_granted")
	}
	recorded := getStringDetail(event, "request_recorded")
	if is(rightsGrants) && (recorded == "false" || recorded == "unclear") && wholeAccount.MatchString(resource) && m.path.traces.Add("unknown rights "+user, "x") {
		report(core.SeverityMedium, "Cloud Rights Changed, Contents Not Recorded",
			"The log does not say which rights or for whom, so 1-SEC cannot tell whether this is harmless. Look at the list of roles there. MITRE ATT&CK T1098.", "cloud_rights_unknown")
	}
	if strings.HasPrefix(whole, "microsoft.") && !is(rightsGrants) && (recorded == "false" || recorded == "unclear") && m.path.traces.Add("unknown contents "+recorded+user, "x") {
		severity, why := core.SeverityLow, "The log does not hold the record in which this began, so 1-SEC cannot tell what it opened, or for whom. Look at the object itself."
		if recorded == "unclear" {
			severity, why = core.SeverityMedium, "Two different requests ran at the same time under the same number, so 1-SEC cannot tell which one this was. Programs seldom do that, and it can hide a change. Look at the object itself."
		}
		report(severity, "Cloud Access Changed, Contents Not Recorded", why+" MITRE ATT&CK T1686.001.", "cloud_contents_unknown")
	}
	if is(bucketPolicies) && !strings.Contains(what(), `"public_access"`) && forAnyone.MatchString(unescaped(what())) {
		severity := core.SeverityHigh
		if websiteFiles(event) {
			severity = core.SeverityLow
		}
		report(severity, "Storage Opened To Everyone",
			"Anyone on the internet may now read it. MITRE ATT&CK T1530.", "public_bucket")
	}
	outside, named := sharedOutside(event)
	shares := is(diskShares) || shareCall.MatchString(whole)
	if shares && (addsShare.MatchString(what()) || outside) ||
		outside && (shareVerb.MatchString(whole) || diskKind.MatchString(getStringDetail(event, "resource_type"))) ||
		// Backup programs export disks every night, so one report a day is enough.
		(copyExport.MatchString(whole) || copyPolicy.MatchString(whole)) && m.path.traces.Add("export "+user, "x") {
		severity := core.SeverityMedium
		if anyoneAdd.MatchString(unescaped(what())) {
			severity = core.SeverityCritical
		} else if ownAccount.MatchString(getStringDetail(event, "new_value")) {
			severity = core.SeverityLow
		} else if named {
			severity = core.SeverityHigh
		}
		report(severity, "Disk Copy Shared Outside The Account",
			"Whoever got access can copy every file and record on it. MITRE ATT&CK T1537.", "cloud_disk_shared")
	}
	if is(machineStarts) {
		if coinMiner.MatchString(what()) {
			report(core.SeverityHigh, "Coin Mining In The Cloud",
				"The start-up text of the machine names a mining program or pool. MITRE ATT&CK T1496.", "cloud_mining")
		}
		if m.regions.record(user, getStringDetail(event, "region")) {
			report(core.SeverityHigh, "Machines Started All Over The World",
				fmt.Sprintf("Within an hour this account started machines in %d regions. Stolen keys are often used this way to mine coins. MITRE ATT&CK T1535.", manyRegions), "cloud_region_spread")
		}
	}
}

var (
	// shareCall is the call that changes who may copy a disk or database copy,
	// also as the command line writes it and with words after it.
	shareCall = regexp.MustCompile(`(?i)\bmodify-?(db-?(cluster-?)?)?(snapshot|image)-?attribute\b`)
	shareVerb = regexp.MustCompile(`(?i)(snapshot|image|disk|volume)[\s_.-]*(shared?|sharing)\b|\bshare[\s_.-]*(db[\s_.-]*)?(cluster[\s_.-]*)?(snapshot|image|disk)`)
	diskKind  = regexp.MustCompile(`(?i)snapshot|\bami\b|disk[_ -]?image|machine[_ -]?image`)

	outsideShare = regexp.MustCompile(`(?i)\b(shared?|sharing|granted|restore permission\w*)\b[^"\n]{0,40}?\b(external|outside|foreign|unknown|third[\s-]?party|another|other|different)\b[^"\n]{0,30}?\b(account|subscription|project|tenant|organi[sz]ation)\b|\bshared?\s+with\s+(the\s+)?(aws\s+)?account\s+\d{12}\b`)
	strangerWord = regexp.MustCompile(`(?i)\b(external|outside|foreign|unknown|third[\s-]?party)\b`)
	unshares     = regexp.MustCompile(`(?i)\b(un-?shar\w*|revok\w*|remov\w*|no longer|stopped sharing|valuesToRemove|denied|blocked)\b`)
)

// sharedOutside reads words that say a copy was given to another account. named
// is true when they call that account a stranger.
func sharedOutside(event *core.SecurityEvent) (outside, named bool) {
	for _, key := range []string{"new_value", "description", "reason", "message", "change_type", "action", "content"} {
		text := truncate(getStringDetail(event, key), core.ShortText)
		if found := outsideShare.FindString(text); found != "" && !unshares.MatchString(text) {
			outside, named = true, named || strangerWord.MatchString(found)
		}
	}
	return outside, named
}

// tightens reports a change that takes access away.
func tightens(event *core.SecurityEvent) bool {
	_, short := actionNames(event)
	if refused(event) || strings.HasPrefix(strings.ToLower(getStringDetail(event, "new_value")), "deny") {
		return true
	}
	return strings.HasPrefix(short, "revoke") || strings.HasPrefix(short, "delete") || strings.HasPrefix(short, "remove")
}

// unescaped makes a policy inside a JSON text searchable.
func unescaped(text string) string { return strings.ReplaceAll(text, `\`, "") }

// refused reports an action that the cloud did not carry out.
func refused(event *core.SecurityEvent) bool {
	switch strings.ToLower(strings.TrimSpace(getStringDetail(event, "error_code"))) {
	case "", "0", "200", "none", "null", "nil", "ok", "success": // some senders always fill it in
	default:
		return true
	}
	for _, key := range []string{"outcome", "status", "result", "status_code"} {
		switch strings.ToLower(strings.TrimSpace(core.DetailText(event, key))) {
		case "denied", "failure", "failed", "refused", "error", "blocked", "accessdenied", "access denied", "unauthorized", "forbidden", "401", "403":
			return true
		}
	}
	return false
}
