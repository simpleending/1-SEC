package supplychain

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// privateName is how companies name packages that only they should have.
	privateName = regexp.MustCompile(`(?i)(^|[-_./@])(internal|private|corp|intranet)([-_./]|$)`)

	addsInstallStep = regexp.MustCompile(`(?i)"(pre|post)?install"\s*:|\b(pre|post)install\b`)
	lostProof       = regexp.MustCompile(`(?i)\b(missing|none|no|absent|removed|unsigned)\b.*\b(previous|earlier|prior|before|used to|until)\b|\b(previous|earlier|prior)\b.*\bhad\b`)

	// readsKeys and foundKeys are how a log tells that something went looking for
	// publishing keys.
	readsKeys   = regexp.MustCompile(`(?i)\b(read|reading|scan|scanning|harvest\w*|collect\w*|dump\w*)\b[^\n]{0,60}(\.npmrc|\.pypirc|\.aws/credentials|\.ssh/|\.git-credentials)`)
	foundKeys   = regexp.MustCompile(`(?i)\b(NPM_TOKEN|_authToken|GITHUB_TOKEN|GH_TOKEN|TWINE_PASSWORD|AWS_SECRET_ACCESS_KEY)\b:?\s+found\b|\bfound\s+(an?\s+)?(NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|TWINE_PASSWORD|AWS_SECRET_ACCESS_KEY)\b`)
	keyKinds    = regexp.MustCompile(`(?i)\.npmrc|\.pypirc|\.aws/credentials|\.ssh/|\.git-credentials|\b(NPM|GITHUB|GH)_TOKEN\b|TWINE_PASSWORD|AWS_SECRET_ACCESS_KEY`)
	installStep = regexp.MustCompile(`(?i)\b(pre|post)-?install\b`)
	publishesIt = regexp.MustCompile(`(?i)\bnpm\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b`)
	installing  = regexp.MustCompile(`(?i)install`)

	movedTag = regexp.MustCompile(`(?i)\btags?\b[^\n]{0,80}\b(previously|formerly|earlier)\s+(pointed|resolved|referred)\b|\btag\b[^\n]{0,60}\b(was|has been)\s+(moved|re-?pointed|re-?tagged|force.?pushed)`)

	protectionOff = regexp.MustCompile(`(?i)\b(protected_branch\.(destroy|policy_override)|repository_ruleset\.destroy|branch[_ .-]?protection([_ .-]?rules?)?[_ .-](disabled?|removed?|deleted?|destroyed))\b`)
	protectionOn  = regexp.MustCompile(`(?i)\bprotected_branch\.create\b|\bbranch[_ .-]?protection([_ .-]?rules?)?[_ .-](restored|enabled|created)\b`)
	weakenedRule  = regexp.MustCompile(`(?i)required_approving_review_count\W{1,4}[1-9]\d*\s*(->|=>|to)\s*0\b|required_(status_checks|pull_request_reviews|signatures)\W{1,4}(removed|disabled|null)\b|allow_force_pushes\W{1,4}(false\s*(->|=>)\s*)?true\b|enforce_admins\W{1,4}true\s*(->|=>)\s*false\b`)
	deploys       = regexp.MustCompile(`(?i)(^|[\W_])(deploy\w*|release|publish|promote|rollout)([\W_]|$)`)

	minerRuns = regexp.MustCompile(`(?i)\bstratum\+(tcp|ssl|tls)://|--donate-level\b|\b(xmrig|xmr-stak|nbminer|lolminer|ethminer|cpuminer|minerd|t-rex)\b[^\n]{0,120}\b(pool|threads|hashrate|accepted|algo)\b`)

	runnerAdded = regexp.MustCompile(`(?i)runner[\w ]*regist|regist\w*[\w ]*runner`)

	exploited = regexp.MustCompile(`(?i)\b(known[\s-]exploited|actively\s+exploited|exploited\s+in\s+the\s+wild|KEV)\b`)
	validSign = regexp.MustCompile(`(?i)^\s*(valid|verified|ok|pass(ed)?|true)\s*$`)

	base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{56,}={0,2}`)
)

var (
	runningNow = regexp.MustCompile(`(?i)(^|[\W_])(deploy(s|ed|ing|ment)?|running|rollout|rolling[\s_-]*out|in[\s_-]*production|prod(uction)?|admission)($|[\W_])`)
	notRunning = regexp.MustCompile(`(?i)\b(not|never|no[\s_-]*longer)[\s_-]+(deployed|running|in[\s_-]*use|in[\s_-]*production)\b|\bnon[\s_-]*prod`)
)

// knownExploited is true when the report says that attackers already use one of
// the weaknesses.
func knownExploited(event *core.SecurityEvent) bool {
	for _, key := range []string{"known_exploited_count", "kev_count", "exploited_count", "known_exploited", "exploited", "kev"} {
		if said := strings.ToLower(getStringDetail(event, key)); said == "true" || said == "yes" || core.DetailInt(event, key) > 0 {
			return true
		}
	}
	report, _ := core.ScanText(getStringDetail(event, "build_log")+"\n"+getStringDetail(event, "findings")+"\n"+event.Summary, core.LongText)
	return exploited.MatchString(report) && !noneExploited.MatchString(report)
}

// beingRun is true when the report says that the software is in use.
func beingRun(event *core.SecurityEvent) bool {
	said := event.Summary
	for _, key := range []string{"action", "status", "stage", "environment"} {
		said += "\n" + getStringDetail(event, key)
	}
	for _, key := range []string{"deployed", "running", "in_use"} {
		if strings.EqualFold(getStringDetail(event, key), "true") {
			return true
		}
	}
	said, _ = core.ScanText(said, core.ShortText)
	return runningNow.MatchString(said) && !notRunning.MatchString(said)
}

// twiceEncoded reports output that was encoded two times, so that the filter of
// the build does not see the secrets in it.
func twiceEncoded(log string) bool {
	log, _ = core.ScanText(log, core.LongText)
	for _, run := range base64Run.FindAllString(log, 20) {
		run = strings.TrimRight(run, "=")
		run = run[:len(run)-len(run)%4] // a cut line still shows what it is
		data, err := base64.RawStdEncoding.DecodeString(run)
		inner := strings.TrimRight(string(data), "=\r\n ")
		if err != nil || len(inner) < 40 {
			continue
		}
		var upper, lower, digit, other bool
		for _, r := range inner {
			switch {
			case r > 127 || !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '+' || r == '/'):
				other = true
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsLower(r):
				lower = true
			case unicode.IsDigit(r):
				digit = true
			}
		}
		if upper && lower && digit && !other {
			return true
		}
	}
	return false
}

// checkRelease reports a package whose new release shows the marks of a take
// over: a private name answered from outside, or an install step that arrives as
// the proof of origin goes.
func (s *Sentinel) checkRelease(event *core.SecurityEvent, name, version, registry string) bool {
	install := getStringDetail(event, "preinstall_script") + getStringDetail(event, "postinstall_script") + getStringDetail(event, "install_script")
	added := addedLines(getStringDetail(event, "diff"))
	if addsInstallStep.MatchString(added) && lostProof.MatchString(getStringDetail(event, "provenance")) {
		s.raiseAlert(event, core.SeverityHigh, "New Release Adds An Install Step And Loses Its Proof Of Origin",
			fmt.Sprintf("Package %s@%s now runs a program when it is installed, and unlike earlier releases it does not show where it was built. A stolen publishing key gives exactly this. Stay on the earlier version until the project explains it. MITRE ATT&CK T1195.002.", name, version),
			"release_lost_provenance")
	}
	if !privateName.MatchString(name) || !publicRegistry.MatchString(registry) || ownScope.MatchString(getStringDetail(event, "scope")) || !farAhead(version) {
		return false
	}
	severity := core.SeverityHigh
	if install != "" || addsInstallStep.MatchString(getStringDetail(event, "package_json")) {
		severity = core.SeverityCritical
	}
	s.raiseAlert(event, severity, "Private Package Name Taken From A Public Registry",
		fmt.Sprintf("%q looks like a package of your own, but it came from %s in version %s. Attackers publish such a name with a high number so that it wins over the private one. Remove it, and treat the keys of this computer as read. MITRE ATT&CK T1195.001.", name, registry, version),
		"dependency_confusion")
	return true
}

// checkProtection reports a branch whose rules were switched off, and what was
// shipped while they were.
func (s *Sentinel) checkProtection(event *core.SecurityEvent, pipeline, action string) {
	pipeline = cmp.Or(pipeline, getStringDetail(event, "user")) // unnamed ones are not all one
	now := time.Now()
	off := protectionOff.MatchString(action)
	if !off && event.Type == "pipeline_config_change" {
		off = weakenedRule.MatchString(getStringDetail(event, "diff"))
	}
	until, open := s.unprotected.Get(pipeline)
	open = open && now.Before(until)
	switch {
	case off:
		s.unprotected.Add(pipeline, now.Add(24*time.Hour))
		if !open {
			s.raiseAlert(event, core.SeverityMedium, "Branch Protection Switched Off",
				fmt.Sprintf("%s removed the rules that guard %q. Code can now go in without a second person. Turn the rules on again, and read what went in meanwhile. MITRE ATT&CK T1562.001.", getStringDetail(event, "user"), pipeline),
				"branch_protection_off")
		}
	case open && protectionOn.MatchString(action):
		// Switching them on again does not review what went in.
		if soon := now.Add(time.Hour); soon.Before(until) {
			s.unprotected.Add(pipeline, soon)
		}
	case open && deploys.MatchString(action) && s.seen.Add("unreviewed "+pipeline, "x"):
		s.raiseAlert(event, core.SeverityHigh, "Code Shipped While Its Protection Was Off",
			fmt.Sprintf("%q was shipped (%s) by %s after its branch rules had been switched off. Nobody had to review this code. Compare it with the last reviewed version. MITRE ATT&CK T1195.002.", pipeline, action, getStringDetail(event, "user")),
			"release_without_review")
	}
}

// farAhead reports a major version far beyond what a young private package has.
// Numbers that are years are not counted.
func farAhead(version string) bool {
	n := major(version)
	return n >= 50 && (n < 1990 || n > 2100)
}

// checkBuildLog reads what a build printed.
func (s *Sentinel) checkBuildLog(event *core.SecurityEvent, pipeline, action string) {
	log, _ := core.ScanText(getStringDetail(event, "build_log"), core.LongText)
	if publishesIt.MatchString(log) && (foundKeys.MatchString(log) || readsKeys.MatchString(log) && installing.MatchString(action+" "+log)) {
		// A release job needs one key. Several, or an install step, are not its work.
		severity, kinds := core.SeverityMedium, map[string]bool{}
		for _, kind := range keyKinds.FindAllString(log, 50) {
			kinds[strings.ToLower(kind)] = true
		}
		if len(kinds) > 1 || installStep.MatchString(action+" "+log) {
			severity = core.SeverityCritical
		}
		s.raiseAlert(event, severity, "Build Step Takes Publishing Keys And Publishes",
			fmt.Sprintf("In pipeline %q a step read the keys of the build and then published packages. A package worm spreads this way. Revoke the publishing keys now and take back what was published. MITRE ATT&CK T1195.002, T1552.001.", pipeline),
			"package_worm")
	}
	if tag := movedTag.FindString(log + "\n" + event.Summary); tag != "" && s.seen.Add("tag "+pipeline, truncate(tag, 200)) {
		s.raiseAlert(event, core.SeverityMedium, "Build Step Changed Behind Its Version Name",
			fmt.Sprintf("Pipeline %q reports that a tag it uses pointed to other code before. Whoever moved it decides what runs in your build. Pin the full commit number, and read what changed. MITRE ATT&CK T1195.001.", pipeline),
			"release_tags_moved")
	}
	text := log + "\n" + getStringDetail(event, "script") + "\n" + getStringDetail(event, "pipeline_config") + "\n" + addedLines(getStringDetail(event, "diff"))
	if minerRuns.MatchString(text) && s.seen.Add("miner "+pipeline, "x") {
		s.raiseAlert(event, core.SeverityHigh, "Coin Miner Running In A Build",
			fmt.Sprintf("Pipeline %q starts a program that mines coins. Somebody uses your build computers for their own money, and may read your secrets there. Stop the run and remove the runner and the workflow. MITRE ATT&CK T1496.", pipeline),
			"build_mining")
	}
}
