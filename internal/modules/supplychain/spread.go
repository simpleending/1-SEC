package supplychain

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// dropSite names services that take in anything without an account. Nobody
	// needs one to install a library.
	dropSite = regexp.MustCompile(`(?i)\b(webhook\.site|requestbin\.\w+|[\w-]+\.m\.pipedream\.net|[\w-]+\.(burpcollaborator\.net|oastify\.com|interact\.sh)|[\w-]+\.oast\.(fun|pro|live|me|online|site)|transfer\.sh|requestcatcher\.com)\b`)
	chatHook = regexp.MustCompile(`(?i)\bdiscord(app)?\.com/api/webhooks/|\bapi\.telegram\.org/bot`)
	anySend  = regexp.MustCompile(`(?i)secret|token|\$\{?\w*(key|pass|b64)|\benv\b|\.env\b|-d\s+@|--data(-binary)?\s+@`)

	hulud       = regexp.MustCompile(`(?i)\bsha[i1]-?hulud\b`)
	huludHunter = regexp.MustCompile(`(?i)\b(scan|check|detect|audit|hunt|block|guard|search|find)\w*\b`)

	// invisible text carries hidden code or orders. Emoji use one or two such
	// characters, and flags up to seven of the second kind.
	invisible = regexp.MustCompile(`[\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}\x{200B}\x{2060}\x{3164}]{5,}|[\x{E0000}-\x{E007F}]{9,}`)

	publishes = regexp.MustCompile(`(?i)^\s*(npm\s+|yarn\s+|pnpm\s+)?publish`)
	tagScope  = regexp.MustCompile(`(?i)\brefs/tags/\S+`)
	badSign   = regexp.MustCompile(`(?i)^\s*(missing|none|no|false|invalid|unsigned|absent|failed)\s*$`)

	policyPassed = regexp.MustCompile(`(?i)^\s*(pass(ed)?|ok|valid|verified|success(ful)?)\s*$`)
	policyFailed = regexp.MustCompile(`(?i)^\s*(fail(ed|ure)?|invalid|rejected|denied)\s*$`)
)

// policyResult reads what a verifier said: "passed", "failed" or something else.
func policyResult(event *core.SecurityEvent) string {
	result, _ := event.Details["provenance_policy_result"].(string) // a bare false is no verdict
	switch {
	case policyPassed.MatchString(result):
		return "passed"
	case policyFailed.MatchString(result):
		return "failed"
	}
	return result
}

// checkPublishing reports one account that puts the same install script into
// many packages at once. That is how a worm spreads through stolen tokens.
func (s *Sentinel) checkPublishing(event *core.SecurityEvent) {
	script := cmp.Or(getStringDetail(event, "preinstall_script"), getStringDetail(event, "postinstall_script"), getStringDetail(event, "install_script"))
	user := getStringDetail(event, "user")
	if script == "" || !publishes.MatchString(getStringDetail(event, "action")) ||
		!s.published.Add(user+"\x00"+truncate(script, 200), getStringDetail(event, "package_name")) {
		return
	}
	severity := core.SeverityMedium
	if origin := getStringDetail(event, "provenance"); origin == "" || badSign.MatchString(origin) {
		severity = core.SeverityHigh
	}
	s.raiseAlert(event, severity,
		"Same Install Script In Many New Releases",
		fmt.Sprintf("%s published %d packages within ten minutes that all start %q when they are installed. A stolen publishing key spreads harmful code this way. Take the releases back, revoke the key, and look at the script. MITRE ATT&CK T1195.002.", cmp.Or(user, "Somebody"), manyReleases, truncate(script, 120)),
		"package_worm")
}

const manyReleases = 5

// checkTags reports many release tags that point to one commit at once. People
// who use the project by tag then run that commit without any change of theirs.
func (s *Sentinel) checkTags(event *core.SecurityEvent) {
	tag := tagScope.FindString(getStringDetail(event, "scope") + " " + event.Summary)
	hash, project := getStringDetail(event, "hash"), getStringDetail(event, "pipeline_name")
	if tag == "" || hash == "" || !s.tags.Add(project+"\x00"+hash, tag) {
		return
	}
	s.raiseAlert(event, core.SeverityCritical,
		"Release Tags Moved To One Commit",
		fmt.Sprintf("Within ten minutes %d or more release tags of %q were pointed to the same commit %s. Everybody who uses these tags now runs that commit. Restore the tags, revoke the key that did it, and pin the full commit hash instead of a tag. MITRE ATT&CK T1195.001.", manyReleases, project, truncate(hash, 12)),
		"release_tags_moved")
}

// checkCarriers reports build files that belong to a known worm or that send
// secrets to a drop site.
func (s *Sentinel) checkCarriers(event *core.SecurityEvent, pipeline, text string) {
	if name := pipeline + " " + getStringDetail(event, "scope") + " " + text; hulud.MatchString(name) && !huludHunter.MatchString(hulud.ReplaceAllString(pipeline, "")) && s.seen.Add("hulud "+pipeline+" "+getStringDetail(event, "scope"), "x") {
		s.raiseAlert(event, core.SeverityCritical,
			"Known Package Worm In A Build",
			fmt.Sprintf("Pipeline %q carries the name of the Shai-Hulud worm, which steals keys from builds and publishes itself in other packages. Stop the build, delete the file and replace every key this account could read. MITRE ATT&CK T1195.002.", pipeline),
			"package_worm")
	}
	for line := range strings.Lines(text) {
		if dropSite.MatchString(line) && anySend.MatchString(line) && s.seen.Add("drop "+pipeline, truncate(line, 200)) {
			s.raiseAlert(event, core.SeverityCritical,
				"Build Sends Secrets To A Drop Site",
				fmt.Sprintf("Pipeline %q sends data to a public service that takes in anything: %q. Stop the build and replace its secrets. MITRE ATT&CK T1567.", pipeline, truncate(strings.TrimSpace(line), 160)),
				"cicd_secret_exposure")
			return
		}
	}
}

// checkHash compares a build or a build step with what was expected.
func (s *Sentinel) checkHash(event *core.SecurityEvent, name string) {
	hash, expected := getStringDetail(event, "hash"), getStringDetail(event, "expected_hash")
	if hash == "" || expected == "" || strings.EqualFold(strings.TrimPrefix(hash, "sha256:"), strings.TrimPrefix(expected, "sha256:")) {
		return
	}
	s.raiseAlert(event, core.SeverityCritical,
		"Build Differs From What Was Expected",
		fmt.Sprintf("%s has the hash %s, but %s was expected. Somebody changed it on the way. Do not use it until you know who. MITRE ATT&CK T1195.002.", name, truncate(hash, 16), truncate(expected, 16)),
		"integrity_violation")
}

// inflated reports a version far above any real one. Attackers choose it so
// that a public package wins over the company's own. Years are fine.
func inflated(version string) bool {
	n := major(version)
	return n >= 999 && (n < 1990 || n > 2100)
}

// major is the first number of a version, or zero when there is none or it is
// too long to be one.
func major(version string) int {
	first, _, _ := strings.Cut(strings.TrimLeft(version, "vV=^~ "), ".")
	n, err := strconv.Atoi(first)
	if err != nil || len(first) >= 8 {
		return 0
	}
	return n
}
