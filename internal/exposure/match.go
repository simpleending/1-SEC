package exposure

import (
	"slices"
	"strings"
)

// Finding statuses. None of them means that an asset is secure.
const (
	StatusAffected    = "affected"
	StatusNoFix       = "affected_no_fix"
	StatusReview      = "review"
	StatusNotAffected = "not_affected"
	StatusRemediated  = "remediated"
	StatusStale       = "stale"
	StatusUnknown     = "unknown"
	StatusUnsupported = "unsupported"
	StatusWithdrawn   = "withdrawn"
)

// Statuses is the complete display order.
var Statuses = []string{StatusAffected, StatusNoFix, StatusReview, StatusStale, StatusUnknown, StatusUnsupported, StatusRemediated, StatusNotAffected, StatusWithdrawn}

// Fix states separate a stated vendor mitigation from an absent fix.
const (
	FixVersion    = "fixed_version"
	FixMitigation = "vendor_mitigation"
	FixNone       = "no_known_fix"
	FixUnknown    = "unknown"
)

type verdict int

const (
	verdictUnknown verdict = iota
	verdictAffected
	verdictClear
	verdictUnsupported
)

// Evidence ranks. Only a record for the component's own scope can confirm.
const (
	rankUpstream   = 1
	rankAggregator = 2
	rankAuthority  = 3
)

type indexed struct {
	advisory *Advisory
	pkg      *affectedPackage
	rank     int
}

// matcher is immutable after construction and safe for concurrent use.
type matcher struct {
	byPackage map[string][]indexed
	byFamily  map[string][]indexed
	alias     map[string]string
	exploited map[string]bool
	feeds     map[string]FeedConfig
	scopes    []string
}

func newMatcher(advisories []Advisory, exploited map[string]bool, feeds []FeedConfig, loaded map[string]bool) *matcher {
	m := &matcher{byPackage: map[string][]indexed{}, byFamily: map[string][]indexed{}, exploited: exploited, feeds: map[string]FeedConfig{}}
	for _, f := range feeds {
		m.feeds[f.Name] = f
		if loaded[f.Name] && f.Authority != AuthorityExploited {
			m.scopes = append(m.scopes, f.Ecosystems...)
		}
	}
	m.alias = aliasGroups(advisories)
	covered := map[string]bool{}
	for i := range advisories {
		a := &advisories[i]
		rank := rankAuthority
		if m.feeds[a.Feed].Authority == AuthorityAggregator {
			rank = rankAggregator
		}
		for j := range a.Affected {
			p := &a.Affected[j]
			if len(m.feeds[a.Feed].Ecosystems) == 0 {
				covered[p.Scope] = true
			}
			item := indexed{a, p, rank}
			key := p.Scope + "\x00" + matchName(p.Scope, p.Name)
			m.byPackage[key] = append(m.byPackage[key], item)
			if osFamily(family(p.Scope)) {
				key := family(p.Scope) + "\x00" + p.Name
				m.byFamily[key] = append(m.byFamily[key], item)
			}
		}
	}
	for s := range covered {
		m.scopes = append(m.scopes, scopeEcosystem(s))
	}
	return m
}

// scopeEcosystem returns a name that feedScope maps back to scope.
func scopeEcosystem(scope string) string {
	head, rest, _ := strings.Cut(scope, ":")
	switch head {
	case "rocky":
		return "Rocky Linux:" + rest
	case "rhel":
		return "Red Hat:enterprise_linux:" + rest
	}
	return scope
}

// aliasGroups joins records that name each other. The preferred identifier is
// the lowest CVE, then the lowest other identifier, so import order is irrelevant.
func aliasGroups(advisories []Advisory) map[string]string {
	parent := map[string]string{}
	var find func(string) string
	find = func(s string) string {
		p, ok := parent[s]
		if !ok || p == s {
			parent[s] = s
			return s
		}
		root := find(p)
		parent[s] = root
		return root
	}
	better := func(a, b string) bool {
		if x, y := strings.HasPrefix(a, "CVE-"), strings.HasPrefix(b, "CVE-"); x != y {
			return x
		}
		return a < b
	}
	for i := range advisories {
		for _, id := range advisories[i].Aliases {
			a, b := find(advisories[i].ID), find(id)
			if a == b {
				continue
			}
			if better(b, a) {
				a, b = b, a
			}
			parent[b] = a
		}
	}
	for id := range parent {
		find(id)
	}
	return parent
}

func (m *matcher) canonical(id string) string {
	if c, ok := m.alias[id]; ok {
		return c
	}
	return id
}

// covers lists the vulnerabilities one record speaks for. A distribution
// notice that names upstream CVEs is evidence for each of them.
func (m *matcher) covers(a *Advisory) []string {
	if len(a.Upstream) == 0 {
		return []string{m.canonical(a.ID)}
	}
	out := make([]string, 0, len(a.Upstream))
	for _, id := range a.Upstream {
		out = append(out, m.canonical(id))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type evidence struct {
	indexed
	verdict          verdict
	version          string // the version that was compared
	fixed            string
	statementApplies bool
	reason           string
}

// Source is one advisory record shown with a finding.
type Source struct {
	Feed      string `json:"feed"`
	Record    string `json:"record"`
	Authority string `json:"authority"`
	Result    string `json:"result"`
	Modified  string `json:"modified"`
	URL       string `json:"url,omitempty"`
	Withdrawn bool   `json:"withdrawn,omitempty"`
}

type result struct {
	id          string
	aliases     []string
	status      string
	fixState    string
	fixed       string
	mitigation  string
	restart     *bool
	ownerReview bool
	conflict    bool
	disputed    bool
	exploited   bool
	severity    string
	score       float64
	summary     string
	published   string
	modified    string
	url         string
	reasons     []string
	sources     []Source
}

func upstreamVersion(scope, v string) string {
	switch family(scope) {
	case "debian", "ubuntu":
		_, up, _, err := splitDebian(v)
		if err != nil {
			return ""
		}
		v = up
	case "rhel", "rocky", "almalinux", "suse", "opensuse":
		m := rpmVersion.FindStringSubmatch(v)
		if m == nil {
			return ""
		}
		v = m[2]
	case "alpine":
		m := apkVersion.FindStringSubmatch(v)
		if m == nil {
			return ""
		}
		v = m[1]
	}
	if i := strings.IndexAny(v, "+~^"); i > 0 {
		v = v[:i]
	}
	return v
}

func (m *matcher) matchBounded(c Component, limit int) ([]result, error) {
	scopeFamily := family(c.Scope)
	groups := map[string][]evidence{}
	pairs := 0
	exceeded := false
	add := func(e evidence) {
		if exceeded {
			return
		}
		for _, id := range m.covers(e.advisory) {
			if _, seen := groups[id]; !seen && len(groups) >= limit {
				exceeded = true
				return
			}
			pairs++
			if pairs > maxFindings {
				exceeded = true
				return
			}
			groups[id] = append(groups[id], e)
		}
	}
	names := []struct{ name, version string }{{c.Name, c.Version}}
	if c.Source != "" {
		if c.Source == c.Name {
			names[0].version = c.SourceVersion
		} else {
			names = append(names, struct{ name, version string }{c.Source, c.SourceVersion})
		}
	}
	released := !strings.HasSuffix(c.Scope, ":")
	for _, n := range names {
		if released {
			for _, item := range m.byPackage[c.Scope+"\x00"+matchName(c.Scope, n.name)] {
				add(judge(item, c, n.version))
			}
		} else {
			for _, item := range m.byFamily[scopeFamily+"\x00"+n.name] {
				add(evidence{indexed: item, version: n.version, reason: "The distribution release was not reported, so this release-specific record cannot be applied."})
			}
		}
	}
	if osFamily(scopeFamily) {
		n := names[len(names)-1]
		for _, item := range m.byPackage["upstream\x00"+strings.ToLower(n.name)] {
			item.rank = rankUpstream
			e := judge(item, Component{Scope: "upstream", Name: c.Name, Train: c.Train}, upstreamVersion(c.Scope, n.version))
			// An upstream number says nothing about a distribution's backports.
			if e.verdict != verdictAffected {
				continue
			}
			e.reason = "The upstream version is in the published range. Distribution packages can carry a backported fix, so the distribution record decides."
			add(e)
		}
	}
	if exceeded {
		return nil, reject(ErrInput, "advisory evidence capacity exceeded")
	}
	out := make([]result, 0, len(groups))
	for id, items := range groups {
		out = append(out, m.combine(id, items, c))
	}
	slices.SortFunc(out, func(a, b result) int { return strings.Compare(a.id, b.id) })
	return out, nil
}

func moduleReason(c Component) string {
	if c.Train == "" {
		return "This is a modular RPM. The enabled module stream was not reported."
	}
	return "This is a modular RPM of the stream " + c.Train + ". The record does not say for which stream its version counts."
}

// judge compares one component version with one affected-package entry.
func judge(item indexed, c Component, version string) evidence {
	e := evidence{indexed: item, version: version}
	p := item.pkg
	if p.Train != "" && c.Train != p.Train {
		if c.Train == "" {
			e.reason = "The advisory applies to release train " + p.Train + ". The report did not state a train."
			return e
		}
		e.verdict, e.reason = verdictClear, "The advisory applies to another release train, "+p.Train+"."
		return e
	}
	// Do not treat malformed installed package SemVer as a confident verdict,
	// even for a literal affected version list. Go and vendor scopes retain
	// their own canonical version forms.
	if scope := family(c.Scope); (scope == "npm" || scope == "crates.io") && version != "" {
		if _, err := compareSemver(version, version); err != nil {
			e.reason = "The installed package version is not valid SemVer."
			return e
		}
	}
	if item.advisory.Status != "" && len(p.Versions) == 0 {
		return statementEvidence(e, "every version")
	}
	if version == "" {
		e.reason = "The installed version is missing or invalid."
		return e
	}
	listed, comparable := listsVersion(p.Versions, version, comparerFor(c.Scope))
	if listed && (item.advisory.Status != "not_affected" || slices.Contains(p.Versions, version)) {
		if item.advisory.Status != "" {
			return statementEvidence(e, "version "+version)
		}
		e.verdict, e.reason = verdictAffected, "Version "+version+" is listed as affected."
		if cmp := comparerFor(c.Scope); cmp != nil {
			_, e.fixed, _ = evaluateRanges(p.Ranges, version, cmp)
		}
		return e
	}
	if item.advisory.Status != "" {
		// The statement is about other versions and settles nothing here.
		e.reason = "The vendor statement covers other versions."
		return e
	}
	if len(p.Ranges) > 0 {
		cmp := comparerFor(c.Scope)
		if cmp == nil {
			e.verdict, e.reason = verdictUnsupported, "Version ordering for this ecosystem is not supported."
			return e
		}
		affected, fixed, err := evaluateRanges(p.Ranges, version, cmp)
		if err != nil {
			e.reason = "Version " + version + " cannot be compared with the published range."
			return e
		}
		e.fixed = fixed
		switch {
		case affected && fixed != "":
			e.verdict, e.reason = verdictAffected, "Version "+version+" is in the affected range, before this range’s fixed endpoint "+fixed+"."
		case affected:
			e.verdict, e.reason = verdictAffected, "Version "+version+" is in the affected range. The record names no fixed version."
		case fixed != "":
			e.verdict, e.reason = verdictClear, "Version "+version+" is at or after fixed version "+fixed+"."
		default:
			e.verdict, e.reason = verdictClear, "Version "+version+" is outside the published affected range."
		}
		if e.verdict == verdictClear && p.Opaque {
			e.verdict, e.reason = verdictUnknown, "Part of the advisory uses source commits that an installed version cannot answer."
		}
		return e
	}
	if p.Opaque {
		e.reason = "The advisory gives no version range that can be compared."
		return e
	}
	if !comparable {
		e.reason = "Version " + version + " cannot be compared with the advisory's version list."
		return e
	}
	e.verdict, e.reason = verdictClear, "Version "+version+" is not in the advisory's explicit version list."
	return e
}

// listsVersion also finds a version that is written another way, such as 1.0 for
// 1.0.0. comparable is false when that cannot be decided.
func listsVersion(list []string, version string, cmp comparer) (listed, comparable bool) {
	if slices.Contains(list, version) {
		return true, true
	}
	if cmp == nil {
		return false, true
	}
	if _, err := cmp(version, version); err != nil {
		return false, false
	}
	comparable = true
	major, minor := leadingNumbers(version)
	for _, v := range list {
		// A list can hold thousands of versions. Most differ at the start.
		if x, y := leadingNumbers(v); x != major || y != minor {
			continue
		}
		n, err := cmp(v, version)
		if err != nil {
			comparable = false
		} else if n == 0 {
			return true, true
		}
	}
	return false, comparable
}

// leadingNumbers returns the first two numbers of a version, without an epoch of
// zero. Two spellings of one version always agree on them.
func leadingNumbers(v string) (major, minor string) {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "0:"), "0!")
	v = strings.TrimLeft(v, "vV")
	number := func() string {
		n := 0
		for n < len(v) && v[n] >= '0' && v[n] <= '9' {
			n++
		}
		s := strings.TrimLeft(v[:n], "0")
		v = v[n:]
		return s
	}
	major = number()
	if strings.HasPrefix(v, ".") {
		v = v[1:]
		minor = number()
	}
	return major, minor
}

func statementEvidence(e evidence, subject string) evidence {
	e.statementApplies = true
	a := e.advisory
	switch a.Status {
	case "not_affected":
		e.verdict, e.reason = verdictClear, "A vendor statement says "+subject+" is not affected. "+a.Justification
	case "affected":
		e.verdict, e.reason = verdictAffected, "A vendor statement says "+subject+" is affected."
	case "will_not_fix":
		e.verdict, e.reason = verdictAffected, "The vendor says "+subject+" is affected and will not be fixed."
	case "no_fix_available":
		e.verdict, e.reason = verdictAffected, "The vendor says "+subject+" is affected and no fix is available."
	case "under_investigation":
		e.reason = "The vendor is still investigating."
	case "disputed":
		e.reason = "The vendor disputes this record."
	case "mitigation":
		e.reason = "The vendor published a mitigation."
	}
	return e
}

// evaluateRanges follows the OSV event algorithm. When the version is affected,
// fixed is the next fix. Otherwise it is the latest fix already included.
func evaluateRanges(ranges [][]rangeEvent, version string, cmp comparer) (affected bool, fixed string, err error) {
	affected, fixed, err = evaluateTimeline(ranges, version, cmp)
	if err != nil || !affected || fixed == "" {
		return
	}
	// A fix in one interval can still be affected in a different interval.
	// Recheck the proposed endpoint against the union, not just its own range.
	stillAffected, _, checkErr := evaluateTimeline(ranges, fixed, cmp)
	if checkErr != nil || stillAffected {
		return true, "", nil
	}
	return
}

func evaluateTimeline(ranges [][]rangeEvent, version string, cmp comparer) (affected bool, fixed string, err error) {
	if _, err = cmp(version, version); err != nil {
		return false, "", err
	}
	next, included := "", ""
	for _, events := range ranges {
		// OSV limit events are bounds, not fixes. Any matching limit
		// admits the range; "*" means unbounded. Do not offer a limit as an upgrade.
		timeline := make([]rangeEvent, 0, len(events))
		hasLimit, inside := false, false
		for _, event := range events {
			if event.Kind != "limit" {
				timeline = append(timeline, event)
				continue
			}
			hasLimit = true
			if event.Version == "*" {
				inside = true
				continue
			}
			n, e := cmp(version, event.Version)
			if e != nil {
				return false, "", e
			}
			if n < 0 {
				inside = true
			}
		}
		if hasLimit && !inside {
			continue
		}
		events = timeline
		slices.SortStableFunc(events, func(a, b rangeEvent) int {
			if a.Kind == "introduced" && a.Version == "0" || b.Kind == "introduced" && b.Version == "0" {
				if a.Version == b.Version && a.Kind == b.Kind {
					return 0
				}
				if a.Kind == "introduced" && a.Version == "0" {
					return -1
				}
				return 1
			}
			n, e := cmp(a.Version, b.Version)
			if e != nil {
				err = e
			}
			if n == 0 { // the order inside a record says nothing
				return sameVersionOrder[a.Kind] - sameVersionOrder[b.Kind]
			}
			return n
		})
		if err != nil {
			return false, "", err
		}
		in, upcoming := false, ""
		opened, closed := "", "" // versions where a range both starts and ends
		for i, e := range events {
			if i == 0 || !sameVersion(events[i-1].Version, e.Version, cmp) {
				opened, closed = "", ""
				for _, o := range events[i:] {
					if !sameVersion(o.Version, e.Version, cmp) {
						break
					}
					if o.Kind == "introduced" {
						opened = o.Version
					} else if o.Kind == "fixed" {
						closed = o.Version
					}
				}
			}
			// Introduced and fixed in one version changes nothing: the range is
			// empty, or two ranges touch.
			if opened != "" && closed != "" && e.Kind != "last_affected" {
				continue
			}
			n := 1
			if e.Kind != "introduced" || e.Version != "0" {
				if n, err = cmp(version, e.Version); err != nil {
					return false, "", err
				}
			}
			switch e.Kind {
			case "introduced":
				if n >= 0 {
					in, upcoming = true, ""
				}
			case "fixed":
				if n >= 0 {
					in = false
					included = later(included, e.Version, cmp)
				} else if in && upcoming == "" {
					upcoming = e.Version
				}
			case "last_affected":
				if n > 0 {
					in = false
				}
			}
		}
		if in {
			affected = true
			next = later(next, upcoming, cmp)
		}
	}
	if affected {
		return true, next, nil
	}
	return false, included, nil
}

func sameVersion(a, b string, cmp comparer) bool {
	if a == b || a == "0" || b == "0" { // "0" is the start of time, not a version
		return a == b
	}
	n, err := cmp(a, b)
	return err == nil && n == 0
}

var sameVersionOrder = map[string]int{"fixed": 0, "introduced": 1, "last_affected": 2}

func later(a, b string, cmp comparer) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if n, err := cmp(a, b); err == nil && n < 0 {
		return b
	}
	return a
}

func (m *matcher) combine(id string, items []evidence, c Component) result {
	r := result{id: id, severity: "unknown", fixState: FixUnknown}
	slices.SortFunc(items, func(a, b evidence) int {
		if a.rank != b.rank {
			return b.rank - a.rank
		}
		if n := strings.Compare(a.advisory.Feed, b.advisory.Feed); n != 0 {
			return n
		}
		return strings.Compare(a.advisory.ID, b.advisory.ID)
	})
	aliases := map[string]bool{}
	seen := map[string]bool{}
	var active []evidence
	ignoredScopedStatement := false
	// Withdrawn sources remain in provenance. Only use their presentation
	// fields on a historical finding that has no applicable live source.
	hasLive := slices.ContainsFunc(items, func(e evidence) bool {
		return e.advisory.Withdrawn == nil && (e.advisory.Status == "" || e.statementApplies)
	})
	for _, e := range items {
		a := e.advisory
		if a.Status != "" && !e.statementApplies {
			ignoredScopedStatement = true
			continue
		}
		if a.Status == "" && len(a.Upstream) == 0 {
			aliases[a.ID] = true
			for _, x := range a.Aliases {
				aliases[x] = true
			}
		}
		if a.Withdrawn == nil {
			active = append(active, e)
		}
		if a.Withdrawn == nil || !hasLive {
			if r.severity == "unknown" && a.Severity != "" && a.Severity != "unknown" {
				r.severity, r.score = a.Severity, a.Score
			}
			if r.summary == "" {
				r.summary = a.Summary
			}
			if r.url == "" {
				r.url = a.URL
			}
			if r.published == "" && !a.Published.IsZero() {
				r.published = a.Published.Format("2006-01-02T15:04:05Z")
			}
		}
		modified := a.Modified.Format("2006-01-02T15:04:05Z")
		r.modified = max(r.modified, modified)
		if key := a.Feed + "\x00" + a.ID; !seen[key] {
			seen[key] = true
			r.sources = append(r.sources, Source{Feed: a.Feed, Record: a.ID, Authority: m.feeds[a.Feed].Authority, Result: e.verdict.String(), Modified: modified, URL: a.URL, Withdrawn: a.Withdrawn != nil})
		}
	}
	r.exploited = m.exploited[id]
	delete(aliases, id)
	for x := range aliases {
		r.aliases = append(r.aliases, x)
		r.exploited = r.exploited || m.exploited[x]
	}
	slices.Sort(r.aliases)
	if len(active) == 0 {
		if ignoredScopedStatement {
			r.status, r.reasons = StatusUnknown, []string{"No supplied vendor statement applies to the reported version and release train."}
			return r
		}
		r.status, r.reasons = StatusWithdrawn, []string{"Every matching record was withdrawn by its source."}
		return r
	}

	// Mitigation, dispute and investigation notes do not decide the version.
	top := 0
	var deciding []evidence
	unlisted, investigating := true, false
	for _, e := range active {
		a := e.advisory
		if a.Unlisted == nil {
			unlisted = false
		}
		r.disputed = r.disputed || a.Disputed || a.Status == "disputed"
		if a.Status == "mitigation" || a.Mitigation != "" {
			if e.rank == rankAuthority && r.mitigation == "" {
				r.mitigation = a.Mitigation
			}
		}
		if a.RestartRequired != nil && r.restart == nil {
			r.restart = a.RestartRequired
		}
		r.ownerReview = r.ownerReview || a.OwnerReview
		r.reasons = append(r.reasons, a.Feed+" · "+e.reason)
		switch a.Status {
		case "mitigation", "disputed":
			continue
		case "under_investigation":
			investigating = true
			continue
		}
		if a.Status != "" && e.verdict == verdictUnknown {
			continue // A statement about other versions.
		}
		if top == 0 {
			top = e.rank
		}
		if e.rank == top {
			deciding = append(deciding, e)
		}
	}
	r.reasons = slices.Compact(r.reasons)

	var affected, clear, unknown, unsupported []evidence
	for _, e := range deciding {
		switch e.verdict {
		case verdictAffected:
			affected = append(affected, e)
		case verdictClear:
			clear = append(clear, e)
		case verdictUnsupported:
			unsupported = append(unsupported, e)
		default:
			unknown = append(unknown, e)
		}
	}
	otherFeed := func(xs, ys []evidence) bool {
		for _, x := range xs {
			for _, y := range ys {
				if x.advisory.Feed != y.advisory.Feed {
					return true
				}
			}
		}
		return false
	}
	// An explicit statement from the same source is more specific than a range.
	stated := func(xs []evidence) bool {
		return slices.ContainsFunc(xs, func(e evidence) bool { return e.advisory.Status != "" })
	}
	sameFeedConflict := false
	if len(affected) > 0 && len(clear) > 0 && !otherFeed(affected, clear) {
		switch {
		case stated(clear) && stated(affected):
			// Both are applicable explicit positions. A shared source does
			// not resolve the contradiction; retain both for human review.
			sameFeedConflict = true
		case stated(clear):
			affected = nil
		default:
			clear = nil // Affected ranges are a union within one source.
		}
	}
	missing := c.Version == "" || !slices.ContainsFunc(deciding, func(e evidence) bool { return e.version != "" })
	switch {
	case len(affected) > 0 && len(clear) > 0:
		r.conflict, r.status = true, StatusReview
		if sameFeedConflict {
			r.reasons = append(r.reasons, "The same source supplies conflicting explicit statements for this version.")
		} else {
			r.reasons = append(r.reasons, "Sources of equal authority disagree.")
		}
	case len(affected) > 0:
		r.status = StatusAffected
		cmp := comparerFor(c.Scope)
		for _, e := range affected {
			if e.fixed != "" && cmp != nil && e.rank != rankUpstream {
				r.fixed = later(r.fixed, e.fixed, cmp)
			}
		}
		final := slices.ContainsFunc(affected, func(e evidence) bool {
			return e.advisory.Status == "will_not_fix" || e.advisory.Status == "no_fix_available"
		})
		// One branch without a fix keeps the fix state open.
		if r.fixed != "" {
			// Validate a candidate across *all* equally authoritative applicable
			// records, including reintroductions, literal affected versions, opaque
			// records, and vendor statements scoped to the candidate rather than the
			// currently installed version. No unverified upgrade promises.
			for _, e := range items {
				if e.advisory.Withdrawn != nil || e.rank != top {
					continue
				}
				// Do not equate binary package and source package version identities.
				if e.pkg.Train != "" && c.Train != "" && c.Train != e.pkg.Train {
					continue
				}
				if e.pkg.Scope != c.Scope || (e.pkg.Name != c.Name && e.pkg.Name != c.Source) || (c.Source != "" && c.Source != c.Name && c.SourceVersion != c.Version) {
					final = true
					break
				}
				at := judge(e.indexed, c, r.fixed)
				if e.advisory.Status != "" {
					if !at.statementApplies && (e.pkg.Train == "" || c.Train != "") {
						continue
					}
					if at.verdict == verdictClear {
						continue
					}
					final = true
					break
				}
				if at.verdict != verdictClear || e.pkg.Opaque {
					final = true
					break
				}
			}
		}
		if final {
			r.fixed = ""
		}
		switch {
		case r.fixed != "":
			r.fixState = FixVersion
		case r.mitigation != "":
			r.status, r.fixState = StatusNoFix, FixMitigation
		default:
			r.status, r.fixState = StatusNoFix, FixNone
		}
		if top == rankUpstream {
			r.status, r.fixState = StatusReview, FixUnknown
		}
		if c.ManagedBy != "" {
			r.status, r.fixState, r.fixed = StatusReview, FixUnknown, ""
			r.reasons = append(r.reasons, "This runtime is managed by "+c.ManagedBy+". Its package record decides the patch state.")
		}
		if len(unknown) > 0 && r.status != StatusReview {
			r.reasons = append(r.reasons, "Another record of equal authority could not be applied.")
		}
		if strings.Contains(c.Version, ".module") && family(c.Scope) != "debian" {
			r.status, r.fixState, r.fixed = StatusReview, FixUnknown, ""
			r.reasons = append(r.reasons, moduleReason(c))
		}
	case len(unsupported) > 0:
		r.status = StatusUnsupported
	case len(unknown) > 0:
		r.status = StatusUnknown
		if !missing && slices.ContainsFunc(unknown, func(e evidence) bool { return e.pkg != nil && (e.pkg.Opaque || e.pkg.Train != "") }) {
			r.status = StatusReview
		}
	case len(clear) > 0:
		r.status = StatusNotAffected
		if strings.Contains(c.Version, ".module") && family(c.Scope) != "debian" && !stated(clear) {
			r.status = StatusReview
			r.reasons = append(r.reasons, moduleReason(c))
		}
	default:
		r.status = StatusReview
	}
	if r.status == StatusAffected || r.status == StatusNoFix || r.status == StatusNotAffected {
		switch {
		case r.disputed:
			r.status = StatusReview
			r.reasons = append(r.reasons, "The record is disputed.")
		case investigating:
			r.status = StatusReview
		case unlisted:
			r.status = StatusReview
			r.reasons = append(r.reasons, "The latest complete snapshot no longer lists this record.")
		}
	}
	return r
}

func (v verdict) String() string {
	switch v {
	case verdictAffected:
		return "affected"
	case verdictClear:
		return "not_affected"
	case verdictUnsupported:
		return "unsupported"
	}
	return "undetermined"
}

// coverage tells whether any loaded feed speaks for a component at all.
func (m *matcher) coverage(c Component) string {
	switch {
	case c.Version == "":
		return "version_unknown"
	case strings.HasSuffix(c.Scope, ":"):
		return "release_unknown"
	case scopeCovered(m.scopes, c.Scope):
		return "covered"
	}
	return "no_feed"
}
