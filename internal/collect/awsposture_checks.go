package collect

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/awspolicy"
	"github.com/1sec-project/1sec/internal/core"
)

// awsFinding is one fault of one resource. The resource names it in full, also
// what would otherwise hide a change, such as the port or the trusted account.
type awsFinding struct {
	finding, region, resource string
	severity                  core.Severity
	name, part                string // what the commands act on
	detail                    string
	port                      string
	group                     string // new findings with the same group share one alert
	quiet                     bool   // a stronger finding of the same resource already alerts
	unsure                    bool   // the severity is a guess, because a call failed
}

// awsCheck says which calls a finding rests on. When one of them was refused or
// failed, not seeing the finding proves nothing.
type awsCheck struct {
	finding string
	kind    string // resource type of the snapshot that it belongs to
	global  bool   // judged for the whole account, not region by region
	needs   []awsCall
	helps   []awsCall // tell only how serious it is, or whether something else covers it
	find    func(*awsFacts) []awsFinding
}

var awsChecks = []awsCheck{
	{"root_without_mfa", "account", true, []awsCall{callAccount}, nil, findRootWithoutMFA},
	{"root_access_key", "account", true, []awsCall{callAccount}, nil, findRootKey},
	{"account_public_access_block_incomplete", "account", true, []awsCall{callAccountBlock}, nil, findAccountBlock},
	{"public_access_block_incomplete", "storage_bucket", false, []awsCall{callBuckets, callBucketBlock}, []awsCall{callAccountBlock}, findBucketBlock},
	{"bucket_policy_public", "storage_bucket", false, []awsCall{callBuckets, callAccountBlock, callBucketBlock, callBucketPolicy}, nil, findBucketPolicy},
	{"bucket_acl_public", "storage_bucket", false, []awsCall{callBuckets, callAccountBlock, callBucketBlock, callBucketACL}, nil, findBucketACL},
	{"public_database", "database", false, []awsCall{callDatabases}, nil, findPublicDatabase},
	{"database_unencrypted", "database", false, []awsCall{callDatabases}, nil, findPlainDatabase},
	{"public_db_snapshot", "database_snapshot", false, []awsCall{callDBSnapshots, callDBSnapshot}, nil, findShared("public_db_snapshot")},
	{"public_db_cluster_snapshot", "database_snapshot", false, []awsCall{callClusterSnapshots, callClusterSnapshot}, nil, findShared("public_db_cluster_snapshot")},
	{"public_disk_snapshot", "disk_snapshot", false, []awsCall{callDiskSnapshots}, nil, findShared("public_disk_snapshot")},
	{"public_image", "machine_image", false, []awsCall{callImages}, nil, findShared("public_image")},
	{"user_without_mfa", "iam_user", true, []awsCall{callMakeReport, callReport}, []awsCall{callAuthorization}, findUserWithoutMFA},
	{"unused_access_key", "iam_user", true, []awsCall{callMakeReport, callReport}, nil, findUnusedKey},
	{"old_access_key", "iam_user", true, []awsCall{callMakeReport, callReport}, nil, findOldKey},
	{"unused_console_password", "iam_user", true, []awsCall{callMakeReport, callReport}, nil, findUnusedPassword},
	{"admin_access_key", "iam_user", true, []awsCall{callMakeReport, callReport, callAuthorization}, nil, findAdminKey},
	{"admin_policy_custom", "iam_rights", true, []awsCall{callAuthorization}, nil, findAdminPolicy},
	{"admin_compute_role", "iam_rights", true, []awsCall{callAuthorization}, nil, findAdminCompute},
	{"rights_lead_to_admin", "iam_rights", true, []awsCall{callAuthorization}, nil, findWaysUp},
	{"open_ingress", "security_group", false, []awsCall{callGroups}, []awsCall{callInterfaces}, findOpenPorts},
	{"all_ports_open", "security_group", false, []awsCall{callGroups}, []awsCall{callInterfaces}, findAllPorts},
	{"no_trail", "cloudtrail", false, []awsCall{callTrails}, nil, findNoTrail},
	{"trail_not_logging", "cloudtrail", true, []awsCall{callTrails, callTrailStatus}, nil, findTrailOff},
	{"trail_delivery_failing", "cloudtrail", true, []awsCall{callTrails, callTrailStatus}, nil, findTrailFailing},
	{"trail_misses_management_events", "cloudtrail", false, []awsCall{callTrails, callTrailStatus, callTrailSelectors}, nil, findTrailGaps},
	{"trail_without_validation", "cloudtrail", true, []awsCall{callTrails, callTrailStatus}, nil, findTrailUnchecked},
	{"guardduty_off", "guardduty", false, []awsCall{callDetectors, callDetector}, nil, findGuardDutyOff},
	{"imdsv1_allowed", "instance", false, []awsCall{callInstances}, nil, findOldMetadata},
	{"disk_encryption_default_off", "disk_encryption", false, []awsCall{callDiskEncryption}, nil, findPlainDisks},
	{"role_trusts_anyone", "iam_rights", true, []awsCall{callAuthorization}, nil, findOpenRole},
	{"role_trusts_outside_account", "iam_rights", true, []awsCall{callAuthorization}, nil, findOutsideTrust},
	{"role_trusts_any_github_repo", "iam_rights", true, []awsCall{callAuthorization}, nil, findAnyRepository},
	{"public_function_url", "function", false, []awsCall{callFunctions, callFunctionURLs, callFunctionPolicy}, nil, findFunctionURL},
	{"public_function_policy", "function", false, []awsCall{callFunctions, callFunctionPolicy, callAliases, callVersions}, nil, findFunctionPolicy},
	{"eks_public_endpoint", "kubernetes_cluster", false, []awsCall{callClusters, callCluster}, nil, findOpenCluster},
	{"weak_password_policy", "account", true, []awsCall{callPasswordPolicy}, []awsCall{callMakeReport, callReport}, findWeakPasswords},
	{awsUnusedRights, "iam_rights", true, []awsCall{callAuthorization, callMakeUse, callUse}, nil, findUnusedRights},
}

const (
	awsKeyAge         = 90 * 24 * time.Hour
	awsPasswordLength = 14
)

func findRootWithoutMFA(f *awsFacts) []awsFinding {
	if f.summary == nil || f.summary["AccountMFAEnabled"] > 0 {
		return nil
	}
	// A root user without a password and without keys cannot sign in at all.
	// That is the usual state of an account inside an organization.
	if password, known := f.summary["AccountPasswordPresent"]; known && password == 0 && f.summary["AccountAccessKeysPresent"] == 0 {
		return nil
	}
	return []awsFinding{{region: awsGlobal, resource: f.account, severity: core.SeverityCritical}}
}

func findRootKey(f *awsFacts) []awsFinding {
	if f.summary["AccountAccessKeysPresent"] == 0 {
		return nil
	}
	return []awsFinding{{region: awsGlobal, resource: f.account, severity: core.SeverityHigh}}
}

func findAccountBlock(f *awsFacts) []awsFinding {
	if f.accountBlock == nil || f.accountBlock.full() {
		return nil
	}
	return []awsFinding{{region: awsGlobal, resource: f.account, severity: core.SeverityLow}}
}

func (b awsBucket) opens(f *awsFacts) (policy, acl bool) {
	if b.block == nil || f.accountBlock == nil {
		return false, false
	}
	block := b.block.with(f.accountBlock)
	return b.policyPublic && !block.restrict, len(b.everybodyMay) > 0 && !block.ignoreACLs
}

func findBucketBlock(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, b := range f.buckets {
		if b.block == nil || b.block.with(f.accountBlock).full() {
			continue
		}
		policy, acl := b.opens(f)
		detail := "The account-wide block does not close it either."
		if f.accountBlock == nil {
			detail = "The account-wide block could not be read and may still close it."
		}
		found = append(found, awsFinding{region: b.region, resource: b.name, name: b.name, severity: core.SeverityMedium, detail: detail, quiet: policy || acl})
	}
	return found
}

func findBucketPolicy(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, b := range f.buckets {
		if open, _ := b.opens(f); open {
			found = append(found, awsFinding{region: b.region, resource: b.name, name: b.name, severity: core.SeverityMedium})
		}
	}
	return found
}

func findBucketACL(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, b := range f.buckets {
		if _, open := b.opens(f); !open {
			continue
		}
		severity, may := core.SeverityMedium, "read"
		if slices.ContainsFunc(b.everybodyMay, func(right string) bool { return right != "READ" && right != "READ_ACP" }) {
			severity, may = core.SeverityHigh, "change"
		}
		found = append(found, awsFinding{region: b.region, resource: b.name, name: b.name, severity: severity, detail: "Everybody may " + may + " it."})
	}
	return found
}

func findPublicDatabase(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, db := range f.databases {
		if db.public {
			found = append(found, awsFinding{region: db.region, resource: db.region + "/" + db.name, name: db.name, severity: core.SeverityMedium,
				detail: "Whether its security groups let the internet in is a finding of its own."})
		}
	}
	return found
}

func findPlainDatabase(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, db := range f.databases {
		if db.encrypted {
			continue
		}
		name, part := db.name, ""
		if db.cluster != "" { // the instances of a cluster share its storage
			name, part = db.cluster, "cluster"
		}
		found = append(found, awsFinding{region: db.region, resource: db.region + "/" + name, name: name, part: part, severity: core.SeverityMedium})
	}
	return found
}

func findShared(finding string) func(*awsFacts) []awsFinding {
	return func(f *awsFacts) []awsFinding {
		var found []awsFinding
		for _, s := range f.openSnapshots {
			if s.finding != finding {
				continue
			}
			resource, severity := s.name, core.SeverityHigh
			if s.kind == "database_snapshot" { // the other IDs are unique everywhere
				resource = s.region + "/" + s.name
			}
			if finding == "public_image" { // publishing an image is a normal thing to do
				severity = core.SeverityMedium
			}
			found = append(found, awsFinding{region: s.region, resource: resource, name: s.name, severity: severity})
		}
		return found
	}
}

// admins lists the users and roles with full rights, with the policy that gives them.
func (f *awsFacts) admins(kind string) map[string]string {
	open := map[string]string{}
	for _, name := range awsManagedAdmin {
		open["arn:aws:iam::aws:policy/"+name] = name
	}
	for _, p := range f.policies {
		if p.open {
			open[p.arn] = p.arn[strings.LastIndexByte(p.arn, '/')+1:]
		}
	}
	rights := func(who awsIdentity) string {
		for _, arn := range who.managed {
			if name := open[arn]; name != "" {
				return name
			}
		}
		if len(who.openInline) > 0 {
			return who.openInline[0]
		}
		return ""
	}
	groups := map[string]string{}
	for _, who := range f.people {
		if who.kind == "group" {
			groups[who.name] = rights(who)
		}
	}
	admins := map[string]string{}
	for _, who := range f.people {
		if who.kind != kind || who.bounded {
			continue
		}
		policy := rights(who)
		for _, group := range who.groups {
			if policy == "" {
				policy = groups[group]
			}
		}
		if policy != "" {
			admins[who.name] = policy
		}
	}
	return admins
}

func findUserWithoutMFA(f *awsFacts) []awsFinding {
	admins := f.admins("user")
	var found []awsFinding
	for _, u := range f.users {
		if !u.password || u.mfa { // without a password there is no sign-in to protect
			continue
		}
		finding := awsFinding{region: awsGlobal, resource: u.name, name: u.name, severity: core.SeverityMedium}
		if admins[u.name] != "" {
			finding.severity, finding.detail = core.SeverityHigh, "This user has full rights."
		}
		found = append(found, finding)
	}
	return found
}

// unused is true when the key was not used for a long time. A new key gets the
// same time before it counts.
func (k awsKey) unused(now time.Time) bool {
	last := k.used
	if k.created.After(last) {
		last = k.created
	}
	return !last.IsZero() && now.Sub(last) > awsKeyAge
}

func findUnusedKey(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, u := range f.users {
		for _, k := range u.keys {
			if k.unused(f.now) {
				detail := "It was never used."
				if !k.used.IsZero() {
					detail = "It was last used on " + k.used.UTC().Format(time.DateOnly) + "."
				}
				found = append(found, awsFinding{region: awsGlobal, resource: u.name + "/" + k.label, name: u.name, severity: core.SeverityMedium, detail: detail})
			}
		}
	}
	return found
}

func findOldKey(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, u := range f.users {
		for _, k := range u.keys {
			if !k.created.IsZero() && f.now.Sub(k.created) > awsKeyAge && !k.unused(f.now) {
				found = append(found, awsFinding{region: awsGlobal, resource: u.name + "/" + k.label, name: u.name, severity: core.SeverityLow,
					detail: "It was made on " + k.created.UTC().Format(time.DateOnly) + " and is in use."})
			}
		}
	}
	return found
}

func findUnusedPassword(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, u := range f.users {
		last := u.passwordUsed
		if u.passwordChanged.After(last) {
			last = u.passwordChanged
		}
		if u.password && !last.IsZero() && f.now.Sub(last) > awsKeyAge {
			found = append(found, awsFinding{region: awsGlobal, resource: u.name, name: u.name, severity: core.SeverityLow,
				detail: "The last sign-in or password change was on " + last.UTC().Format(time.DateOnly) + "."})
		}
	}
	return found
}

func findAdminKey(f *awsFacts) []awsFinding {
	admins := f.admins("user")
	var found []awsFinding
	for _, u := range f.users {
		if policy := admins[u.name]; policy != "" && len(u.keys) > 0 {
			found = append(found, awsFinding{region: awsGlobal, resource: u.name, name: u.name, severity: core.SeverityMedium, detail: "The rights come from the policy " + policy + "."})
		}
	}
	return found
}

func findAdminPolicy(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, p := range f.policies {
		if _, name, ok := strings.Cut(p.arn, ":policy/"); ok && p.open && p.attached > 0 {
			found = append(found, awsFinding{region: awsGlobal, resource: "policy/" + name, name: "policy/" + name, severity: core.SeverityMedium,
				detail: fmt.Sprintf("It is attached %d times.", p.attached)})
		}
	}
	for _, who := range f.people {
		if who.bounded || who.serviceRole {
			continue
		}
		for _, policy := range who.openInline {
			name := who.kind + "/" + who.name
			found = append(found, awsFinding{region: awsGlobal, resource: name + "/" + policy, name: name, part: policy, severity: core.SeverityMedium})
		}
	}
	return found
}

// An own policy with full rights is a finding already, so a machine role counts
// only when it has one of the policies that AWS keeps.
func findAdminCompute(f *awsFacts) []awsFinding {
	machines := []string{"ec2.amazonaws.com", "lambda.amazonaws.com", "ecs-tasks.amazonaws.com", "pods.eks.amazonaws.com"}
	var found []awsFinding
	for _, who := range f.people {
		if who.kind != "role" || who.bounded || !slices.ContainsFunc(who.trust, func(s awsStatement) bool {
			return strings.EqualFold(s.Effect, "Allow") && slices.ContainsFunc(s.Principal["Service"], func(name string) bool { return slices.Contains(machines, name) })
		}) {
			continue
		}
		for _, policy := range awsManagedAdmin {
			if slices.Contains(who.managed, "arn:aws:iam::aws:policy/"+policy) {
				found = append(found, awsFinding{region: awsGlobal, resource: "role/" + who.name, name: who.name, part: policy, severity: core.SeverityMedium})
				break
			}
		}
	}
	return found
}

// awsPorts are services that should not face the internet. The first group is
// reached by people who manage machines; the rest hold data or give control
// without a sign-in, so nobody opens those to everybody for a good reason.
var (
	awsAdminPorts = []int{22, 23, 3389, 5900, 5985, 5986}
	awsDataPorts  = []int{135, 139, 445, 873, 1433, 1521, 2049, 2375, 2376, 2379, 3306, 5432, 5601, 6379, 6443, 8020, 9042, 9092, 9200, 10250, 11211, 27017}
)

// allPorts is true for a rule that does not choose a service.
func (r awsRule) allPorts() bool {
	return r.protocol == "-1" || (r.protocol == "tcp" || r.protocol == "6") && r.from >= 0 && r.to-r.from >= 60000
}

func (r awsRule) opens(port int) bool {
	return (r.protocol == "tcp" || r.protocol == "6") && !r.allPorts() && r.from >= 0 && r.from <= port && port <= r.to
}

// reach says who can really use an open rule.
func (f *awsFacts) reach(g awsGroup, r awsRule, worst core.Severity) (core.Severity, string) {
	if !f.known(callInterfaces, g.region) {
		return worst, "Whether anything uses this group could not be read."
	}
	use := f.groupUse[g.id]
	switch {
	case r.all4 && use.public4 || r.all6 && use.public6:
		return worst, "A machine or service with a public address uses this group."
	case use.used:
		return core.SeverityMedium, "What uses this group has no public address of its own, but a load balancer may still lead to it."
	}
	return core.SeverityLow, "Nothing uses this group now."
}

func findOpenPorts(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, g := range f.groups {
		for i, port := range slices.Concat(awsAdminPorts, awsDataPorts) {
			worst := core.SeverityCritical
			if i < len(awsAdminPorts) {
				worst = core.SeverityHigh
			}
			severity, detail := core.SeverityInfo, ""
			for _, r := range g.rules {
				if !r.opens(port) {
					continue
				}
				if s, d := f.reach(g, r, worst); s > severity {
					severity, detail = s, d
				}
			}
			if detail != "" {
				number := strconv.Itoa(port)
				found = append(found, awsFinding{region: g.region, resource: g.id + "/" + number, name: g.id, port: number, severity: severity, detail: detail, group: g.id, unsure: !f.known(callInterfaces, g.region)})
			}
		}
	}
	return found
}

func findAllPorts(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, g := range f.groups {
		severity, detail := core.SeverityInfo, ""
		for _, r := range g.rules {
			if !r.allPorts() {
				continue
			}
			if s, d := f.reach(g, r, core.SeverityCritical); s > severity {
				severity, detail = s, d
			}
		}
		if detail != "" {
			found = append(found, awsFinding{region: g.region, resource: g.id, name: g.id, severity: severity, detail: detail, unsure: !f.known(callInterfaces, g.region)})
		}
	}
	return found
}

// regional makes a finding about a setting of a whole region. The same setting
// in many regions has one cause, so these share an alert.
func regional(region string, severity core.Severity) awsFinding {
	return awsFinding{region: region, resource: region, severity: severity, group: "regions"}
}

func (f *awsFacts) known(call awsCall, region string) bool {
	o := f.calls[awsPlace{call, region}]
	return o != nil && !o.denied && !o.failed
}

func (f *awsFacts) trailsOf(region string) []awsTrail {
	var trails []awsTrail
	for _, t := range f.trails {
		if slices.Contains(t.regions, region) {
			trails = append(trails, t)
		}
	}
	return trails
}

func findNoTrail(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, region := range f.regions {
		if f.known(callTrails, region) && len(f.trailsOf(region)) == 0 {
			found = append(found, regional(region, core.SeverityHigh))
		}
	}
	return found
}

func (t awsTrail) on() bool { return t.logging != nil && *t.logging }

// A stopped trail is harmless where another one records.
func findTrailOff(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, t := range f.trails {
		if t.logging == nil || *t.logging {
			continue
		}
		bare := slices.ContainsFunc(t.regions, func(region string) bool {
			return !slices.ContainsFunc(f.trailsOf(region), func(o awsTrail) bool { return o.logging == nil || *o.logging })
		})
		if bare {
			found = append(found, awsFinding{region: t.home, resource: t.arn, name: t.arn, severity: core.SeverityHigh})
		}
	}
	return found
}

func findTrailFailing(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, t := range f.trails {
		if t.on() && t.deliveryFails {
			found = append(found, awsFinding{region: t.home, resource: t.arn, name: t.arn, part: t.bucket, severity: core.SeverityMedium})
		}
	}
	return found
}

func findTrailGaps(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, region := range f.regions {
		running, arn := false, ""
		covered := slices.ContainsFunc(f.trailsOf(region), func(t awsTrail) bool {
			if t.logging == nil || t.on() && t.records == nil {
				return true // not known, and the check says so
			}
			if t.on() {
				running, arn = true, t.arn
			}
			return t.on() && *t.records
		})
		if running && !covered {
			finding := regional(region, core.SeverityMedium)
			finding.name = arn
			found = append(found, finding)
		}
	}
	return found
}

func findTrailUnchecked(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, t := range f.trails {
		if t.on() && t.own && !t.validated { // only the owner can change a trail
			found = append(found, awsFinding{region: t.home, resource: t.arn, name: t.arn, severity: core.SeverityLow})
		}
	}
	return found
}

func findGuardDutyOff(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, region := range f.regions {
		if detector, known := f.detectors[region]; known && !detector.on {
			finding := regional(region, core.SeverityMedium)
			finding.part = detector.id
			found = append(found, finding)
		}
	}
	return found
}

func findOldMetadata(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, m := range f.instances {
		if m.oldMetadata {
			found = append(found, awsFinding{region: m.region, resource: m.id, name: m.id, severity: core.SeverityMedium})
		}
	}
	return found
}

func findPlainDisks(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, region := range f.regions {
		if on, known := f.diskEncryption[region]; known && !on {
			found = append(found, regional(region, core.SeverityLow))
		}
	}
	return found
}

// roleTrust calls see for each statement that lets an AWS account take a role.
func (f *awsFacts) roleTrust(see func(role awsIdentity, s awsStatement, everybody bool)) {
	for _, role := range f.people {
		if role.kind != "role" || role.serviceRole {
			continue
		}
		for _, s := range role.trust {
			if s.permits("sts:AssumeRole") {
				// Allow with NotPrincipal means everybody except the named ones.
				see(role, s, slices.Contains(s.Principal["AWS"], "*") || len(s.NotPrincipal) > 0)
			}
		}
	}
}

func findOpenRole(f *awsFacts) []awsFinding {
	var found []awsFinding
	f.roleTrust(func(role awsIdentity, s awsStatement, everybody bool) {
		limits := s.Condition.Limits()
		if !everybody || limits.Named() {
			return
		}
		finding := awsFinding{region: awsGlobal, resource: "role/" + role.name, name: role.name, severity: core.SeverityCritical}
		if limits.ExternalID || limits.Other {
			finding.severity, finding.detail = core.SeverityHigh, "It has a condition, but none that says which account may use it."
		}
		found = append(found, finding)
	})
	return found
}

var awsPlainRX = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func findOutsideTrust(f *awsFacts) []awsFinding {
	var found []awsFinding
	f.roleTrust(func(role awsIdentity, s awsStatement, everybody bool) {
		limits := s.Condition.Limits()
		report := func(who, detail string, severity core.Severity) {
			if who != f.account && awsPlainRX.MatchString(who) {
				found = append(found, awsFinding{region: awsGlobal, resource: "role/" + role.name + "/trusts/" + who, name: role.name, severity: severity, detail: detail, group: role.name})
			}
		}
		if !everybody {
			for _, principal := range s.Principal["AWS"] {
				severity, detail := core.SeverityMedium, "It trusts account "+awspolicy.AccountOf(principal)+"."
				if limits.ExternalID { // the usual form for a service that somebody hired
					severity, detail = core.SeverityLow, detail+" An external ID is set."
				}
				report(awspolicy.AccountOf(principal), detail, severity)
			}
			return
		}
		switch {
		case len(limits.Accounts) > 0:
			for _, account := range limits.Accounts {
				report(account, "It trusts account "+account+".", core.SeverityMedium)
			}
		case len(limits.Orgs) > 0:
			for _, org := range limits.Orgs {
				report(org, "It trusts every account of organization "+org+". This check cannot see whether that is yours.", core.SeverityLow)
			}
		case limits.Network:
			report("one-network", "It trusts every account, but only from some addresses, networks or buckets.", core.SeverityLow)
		}
	})
	return found
}

func findAnyRepository(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, role := range f.people {
		if role.kind != "role" {
			continue
		}
		if slices.ContainsFunc(role.trust, func(s awsStatement) bool {
			return s.permits("sts:AssumeRoleWithWebIdentity") && !s.Condition.NamesGitHubSource() &&
				slices.ContainsFunc(s.Principal["Federated"], func(name string) bool {
					return strings.HasSuffix(strings.ToLower(name), ":oidc-provider/"+awspolicy.GitHub)
				})
		}) {
			found = append(found, awsFinding{region: awsGlobal, resource: "role/" + role.name, name: role.name, severity: core.SeverityHigh})
		}
	}
	return found
}

func findFunctionURL(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, function := range f.functions {
		for _, alias := range function.openURLs {
			resource := function.region + "/" + function.name
			if alias != "" {
				resource += ":" + alias
			}
			found = append(found, awsFinding{region: function.region, resource: resource, name: function.name, part: alias, severity: core.SeverityMedium})
		}
	}
	return found
}

func findFunctionPolicy(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, function := range f.functions {
		for _, rule := range function.openTo {
			name, detail := function.name, "The statement is "+rule.statement+"."
			if rule.qualifier != "" {
				name += ":" + rule.qualifier
				detail += " It belongs to the alias or version " + rule.qualifier + "."
			}
			found = append(found, awsFinding{region: function.region, resource: function.region + "/" + name + "/" + rule.statement, name: name, part: rule.statement,
				severity: core.SeverityHigh, detail: detail, group: function.region + "/" + function.name})
		}
	}
	return found
}

func findOpenCluster(f *awsFacts) []awsFinding {
	var found []awsFinding
	for _, cluster := range f.clusters {
		if cluster.open {
			found = append(found, awsFinding{region: cluster.region, resource: cluster.region + "/" + cluster.name, name: cluster.name, severity: core.SeverityMedium})
		}
	}
	return found
}

func findWeakPasswords(f *awsFacts) []awsFinding {
	// Where everybody signs in through a central service, no password follows this rule.
	nobody := f.known(callReport, awsGlobal) && !slices.ContainsFunc(f.users, func(u awsUser) bool { return u.password })
	if f.passwordLength == 0 || f.passwordLength >= awsPasswordLength || nobody {
		return nil
	}
	return []awsFinding{{region: awsGlobal, resource: f.account, severity: core.SeverityLow,
		detail: fmt.Sprintf("%d characters are enough now; %d is a better minimum.", f.passwordLength, awsPasswordLength)}}
}
