package cloudposture

import (
	"cmp"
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
	manyRewrites    = 50 // objects within an hour
	graphicsRegions = 4
)

var (
	ownerKey    = regexp.MustCompile(`(?i)server-side-encryption-customer-algorithm|\bSSE[-_]?C\b|sseCustomerAlgorithm|customer[- _](provided|supplied)([- _]encryption)?[- _]key`)
	serverRole  = regexp.MustCompile(`(?i)\bassumed-role/[^/\s]+/i-[0-9a-f]+\b|^AROA\w*:i-[0-9a-f]+\b`)
	readsSecret = map[string]bool{"getsecretvalue": true, "batchgetsecretvalue": true, "getparameter": true, "getparameters": true, "getparametersbypath": true, "accesssecretversion": true}
	graphics    = regexp.MustCompile(`(?i)\b(p[3-6][a-z]*\.\w+|g[4-7][a-z]*\.(12|16|24|48)xlarge|Standard_N[CDV]\w+|a[2-4]-(high|mega|ultra)gpu\w*)`)

	trustedPlace = regexp.MustCompile(`(?i)\b(named|trusted)[\s_-]*(locations?|ips?|networks?|offices?)\b`)
	signInRule   = regexp.MustCompile(`(?i)\bconditional[\s_-]*access\b|\bsign[\s_-]?on[\s_-]*polic|\b(mfa|multi.?factor)\b`)
	excluded     = regexp.MustCompile(`(?i)\bexclud\w*"?\s*[:=]\s*\[?([^\]\n;]*)`)
	addressRange = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b|\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?`)
)

// accountWatch remembers for each cloud account what an intruder changes.
type accountWatch struct {
	mu       sync.Mutex
	rewrites *core.ManyWatch
	servers  *lru.Cache[string, *serverUse]
	graphics *lru.Cache[string, *regionUse]
	trusts   *lru.Cache[string, newTrust] // outside accounts that a role just let in
}

// serverUse knows the programs and addresses of one server's identity.
type serverUse struct {
	programs, addresses map[string]bool
	reported            map[string]serverReport // by address
}

type serverReport struct {
	at       time.Time
	severity core.Severity
}

func newAccountWatch() *accountWatch {
	servers, _ := lru.New[string, *serverUse](8192)
	graphics, _ := lru.New[string, *regionUse](4096)
	trusts, _ := lru.New[string, newTrust](1024)
	return &accountWatch{rewrites: core.NewManyWatch(manyRewrites, time.Hour, true), servers: servers, graphics: graphics, trusts: trusts}
}

// elsewhere is true when a server's identity turns up at a new public address
// with a program it never used, or one that hides its name. A known program at
// a new address is the way out of the server's own network.
func (w *accountWatch) elsewhere(user, address, program string) bool {
	program, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(program)), "/")
	w.mu.Lock()
	defer w.mu.Unlock()
	u, ok := w.servers.Get(user)
	if !ok {
		u = &serverUse{programs: map[string]bool{}, addresses: map[string]bool{address: true}, reported: map[string]serverReport{}}
		w.servers.Add(user, u)
	}
	if u.addresses[address] || !publicAddress(address) || program != "" && u.programs[program] {
		if len(u.addresses) < 100 {
			u.addresses[address] = true
		}
		if len(u.programs) < 50 && program != "" {
			u.programs[program] = true
		}
		return false
	}
	return true
}

// graphicsIn returns the number of regions each time one is added.
func (w *accountWatch) graphicsIn(user, region string) int {
	if region == "" || user == "" {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	u, ok := w.graphics.Get(user)
	if !ok || time.Since(u.since) > time.Hour {
		u = &regionUse{since: time.Now(), regions: map[string]bool{}}
		w.graphics.Add(user, u)
	}
	if u.regions[region] || len(u.regions) >= graphicsRegions {
		return 0
	}
	u.regions[region] = true
	return len(u.regions)
}

// checkTakeover reports what people do with a stolen cloud account.
func (m *Manager) checkTakeover(event *core.SecurityEvent, whole, short string, what func() string) {
	user, resource := cloudUser(event), getStringDetail(event, "resource")
	if (short == "copyobject" || short == "putobject") && user != "" && ownerKey.MatchString(what()) &&
		m.accounts.rewrites.Add(user, resource+objectName(event)) {
		// Backup programs write new files this way. Only a copy replaces old ones.
		report, severity := m.observe, core.SeverityHigh
		if short == "copyobject" {
			report, severity = m.raiseAlert, core.SeverityCritical
		}
		report(event, severity,
			"Stored Files Locked With A Foreign Key",
			fmt.Sprintf("%s wrote %d files within an hour, the last one %s, each locked with a key that the cloud does not keep. Without that key nobody can read them again. If this is not your own backup program, stop this account now and use older versions of the files. MITRE ATT&CK T1486.", user, manyRewrites, resource),
			"cloud_ransom")
	}
	if server := cmp.Or(getStringDetail(event, "user"), getStringDetail(event, "principal_id")); serverRole.MatchString(server) && m.accounts.elsewhere(server, event.SourceIP, event.UserAgent) {
		severity := core.SeverityMedium
		if readsSecret[short] {
			severity = core.SeverityHigh
		}
		if m.accounts.first(server, event.SourceIP, severity) {
			m.raiseAlert(event, severity,
				"Server Identity Used From Somewhere Else",
				fmt.Sprintf("%s belongs to one server, but %s used it with a program that server never used (%s) to run %s. Its keys may have been taken. If the server did not get this address itself, end its sessions and check it. MITRE ATT&CK T1552.005, T1078.004.", server, event.SourceIP, cmp.Or(event.UserAgent, "it hides its name"), whole),
				"cloud_identity_stolen")
		}
	}
	if machineStarts[short] || machineStarts[whole] {
		if graphics.MatchString(resource + " " + getStringDetail(event, "instance_type")) {
			severity := core.SeverityMedium // a model server in two places
			regions := m.accounts.graphicsIn(user, getStringDetail(event, "region"))
			if regions == graphicsRegions {
				severity = core.SeverityHigh
			}
			if regions == 2 || regions == graphicsRegions {
				m.observe(event, severity,
					"Expensive Machines Started In Several Regions",
					fmt.Sprintf("Within an hour %s started large graphics machines in %d regions, the last one %s. Stolen keys are used this way, and the bill grows by the hour. MITRE ATT&CK T1496, T1535.", user, regions, getStringDetail(event, "region")),
					"cloud_region_spread")
			}
			if user != "" && (m.path.quotas.Full(user) || keepsMachine.MatchString(what())) && m.path.graphicsNow(user) {
				m.observe(event, core.SeverityHigh,
					"Expensive Machines Started By A Suspicious Account",
					fmt.Sprintf("%s started large graphics machines (%s) after asking for the limits of the account in many places, or locked them against being switched off. Stolen keys are used this way to mine coins, and the bill grows by the hour. MITRE ATT&CK T1496.", user, resource),
					"cloud_mining")
			}
		}
	}
	m.checkSignInRule(event, whole+" "+resource, user)
}

// first reports each new address of a server once a day, and again if it gets worse.
func (w *accountWatch) first(user, address string, severity core.Severity) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	u, ok := w.servers.Get(user)
	if !ok {
		return false
	}
	if last, known := u.reported[address]; known && severity <= last.severity && time.Since(last.at) < 24*time.Hour || len(u.reported) >= 100 {
		return false
	}
	u.reported[address] = serverReport{time.Now(), severity}
	return true
}

// checkSignInRule reports a new hole in the rules for signing in.
func (m *Manager) checkSignInRule(event *core.SecurityEvent, what, user string) {
	before, after := getStringDetail(event, "old_value"), getStringDetail(event, "new_value")
	if after == "" || len(after) > core.ShortText || len(before) > core.ShortText {
		return
	}
	if trustedPlace.MatchString(what) {
		own, err := netip.ParseAddr(event.SourceIP)
		worst, worstPart, worstWhy := core.SeverityInfo, "", ""
		for _, part := range addressRange.FindAllString(after, 1000) {
			if strings.Contains(before, part) {
				continue
			}
			if !strings.Contains(part, "/") {
				part += "/128"
				if strings.Contains(part, ".") {
					part = strings.TrimSuffix(part, "/128") + "/32"
				}
			}
			added, bad := netip.ParsePrefix(part)
			if bad != nil {
				continue
			}
			severity, why := core.SeverityLow, "Check that the range belongs to your own office."
			if err == nil && added.Contains(own.Unmap()) && !own.Unmap().IsPrivate() {
				// An administrator in the office adds the office like this too.
				severity, why = core.SeverityMedium, "The change came from this same range, so the sender now skips the extra checks. That is normal only from your own office."
			}
			if added.Bits() < 16 && !added.Addr().IsPrivate() {
				severity, why = core.SeverityHigh, "This is a large part of the internet."
			}
			if severity > worst {
				worst, worstPart, worstWhy = severity, part, why
			}
		}
		if worst > core.SeverityInfo {
			m.observe(event, worst,
				"New Trusted Address For Signing In",
				fmt.Sprintf("%s added %s to the trusted places. %s MITRE ATT&CK T1556.009.", user, worstPart, worstWhy),
				"sign_in_rule_weakened")
		}
	}
	if signInRule.MatchString(what) {
		if out := newExclusions(before, after); len(out) > 0 {
			m.raiseAlert(event, core.SeverityMedium,
				"Exception Added To A Sign-in Rule",
				fmt.Sprintf("%s took %s out of %s. These accounts or places no longer need the extra proof. MITRE ATT&CK T1556.009.", user, strings.Join(out, ", "), getStringDetail(event, "resource")),
				"sign_in_rule_weakened")
		}
	}
}

func newExclusions(before, after string) (added []string) {
	list := func(text string) (out []string) {
		for _, found := range excluded.FindAllStringSubmatch(text, 20) {
			for _, part := range strings.Split(found[1], ",") {
				if part = strings.Trim(part, " \t\"'[]"); part != "" {
					out = append(out, part)
				}
			}
		}
		return out
	}
	known := map[string]bool{}
	for _, part := range list(before) {
		known[part] = true
	}
	for _, part := range list(after) {
		if !known[part] && len(added) < 10 {
			added = append(added, part)
		}
	}
	return added
}
