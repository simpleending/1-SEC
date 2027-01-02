package exposure

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Kinds of findings in a project.
const (
	FindingVulnerable = "vulnerable"
	FindingMalicious  = "malicious"
	// FindingUndecided is an advisory that names the package, without enough
	// evidence to say whether this version is meant.
	FindingUndecided = "undecided"
)

// ProjectFinding is one advisory that speaks for one package.
type ProjectFinding struct {
	Kind           string     `json:"kind"`
	ID             string     `json:"id"`
	Aliases        []string   `json:"aliases,omitempty"`
	Scope          string     `json:"ecosystem"`
	Name           string     `json:"package"`
	Version        string     `json:"version"`
	Source         string     `json:"source_package,omitempty"`
	Files          []string   `json:"files"`
	Dev            bool       `json:"dev,omitempty"`
	Registry       string     `json:"registry,omitempty"`
	Severity       string     `json:"severity"` // critical, high, medium, low, none or unknown
	Score          float64    `json:"score,omitempty"`
	FixedVersion   string     `json:"fixed_version,omitempty"`
	NoFix          bool       `json:"no_known_fix,omitempty"`
	KnownExploited bool       `json:"known_exploited"`
	EPSS           *EPSSScore `json:"epss,omitempty"`
	Summary        string     `json:"summary,omitempty"`
	URL            string     `json:"url,omitempty"`
	Reasons        []string   `json:"reasons,omitempty"`
	// Use is set only when somebody asked for it, see AddUses.
	Use *Use `json:"use,omitempty"`

	weak []weakImport
}

// Report is the judgement over one project.
type Report struct {
	*Project
	Findings []ProjectFinding `json:"findings"`
	Data     []DataFile       `json:"data"`
	// UsageNotes say what AddUses could not read.
	UsageNotes []string `json:"usage_notes,omitempty"`
}

// maxFindingsPerPackage is far above any real package: the Linux kernel of a
// distribution has several thousand.
const maxFindingsPerPackage = 20000

// Match compares the packages with the fetched data. Data that is missing or
// older than maxAge is written down as unchecked.
func (p *Project) Match(d *PublicData, maxAge time.Duration) (*Report, error) {
	r := &Report{Project: p, Findings: []ProjectFinding{}, Data: []DataFile{}}
	now := d.now()
	note := func(head DataFile) {
		r.Data = append(r.Data, head)
		if age := head.Age(now); age > maxAge || age < -time.Hour {
			advice := "; fetch it again"
			if age > maxAge && now.Sub(head.FetchedAt) < 24*time.Hour {
				advice = ", and its source has nothing newer"
			}
			p.unchecked("", "the %s data is %s%s", head.Name, dataAge(age), advice)
		}
		if head.Rejected > 0 {
			p.unchecked("", "%d records of the %s data could not be read", head.Rejected, head.Name)
		}
	}
	want := map[string]map[string]bool{}
	missing := map[string]int{}
	for i := range p.Packages {
		c := p.Packages[i].Component
		name := osvName(c.Scope)
		if name == "" || strings.HasSuffix(c.Scope, ":") {
			missing[c.Scope]++
			continue
		}
		if want[name] == nil {
			want[name] = map[string]bool{}
		}
		for _, key := range packageKeys(c) {
			want[name][key] = true
		}
	}
	for scope, n := range missing {
		p.unchecked("", "%d packages of %q belong to a system or release that is not known here", n, clean(scope, 80))
	}
	var advisories []Advisory
	without := map[string]bool{}
	for _, name := range p.Ecosystems() {
		if want[name] == nil {
			continue
		}
		found, head, err := d.advisories(name, want[name], maxAdvisories-len(advisories))
		if err != nil {
			without[name] = true
			p.unchecked("", "%v, so none of its packages were checked", err)
			continue
		}
		note(head)
		advisories = append(advisories, found...)
	}
	exploited, head, err := d.exploited()
	if err != nil {
		p.unchecked("", "%v, so nobody can say which weaknesses are attacked now", err)
		p.Unchecked[len(p.Unchecked)-1].Weakness = true
	} else {
		note(head)
	}
	m := newMatcher(advisories, exploited, []FeedConfig{{Name: "osv", Authority: AuthorityAggregator}}, map[string]bool{"osv": true})
	parts := weakParts(advisories)
	unversioned := 0
	for i := range p.Packages {
		pkg := &p.Packages[i]
		name := osvName(pkg.Scope)
		if name == "" || without[name] || strings.HasSuffix(pkg.Scope, ":") {
			continue
		}
		if pkg.Version == "" {
			unversioned++
		}
		results, err := m.matchBounded(pkg.Component, maxFindingsPerPackage)
		if err != nil {
			p.unchecked("", "%s has more advisories than can be judged", clean(pkg.Name, 200))
			continue
		}
		for _, item := range results {
			if f, ok := projectFinding(pkg, item); ok {
				f.weak = parts(&f)
				r.Findings = append(r.Findings, f)
			}
		}
		if len(r.Findings) > maxFindings {
			return nil, errors.New("the project has more findings than can be held")
		}
	}
	if unversioned > 0 {
		p.unchecked("", "%d packages have no readable version", unversioned)
	}
	if undecided := r.Count(FindingUndecided); undecided > 0 {
		p.unchecked("", "%d advisories name a package here, but its version cannot be compared with them", undecided)
		p.Unchecked[len(p.Unchecked)-1].Weakness = !slices.ContainsFunc(r.Findings, func(f ProjectFinding) bool {
			return f.Kind == FindingUndecided && slices.ContainsFunc(append([]string{f.ID}, f.Aliases...), hostileID)
		})
	}
	r.addEPSS(d, note)
	r.sort()
	return r, nil
}

// Count gives the number of findings of one kind.
func (r *Report) Count(kind string) (n int) {
	for i := range r.Findings {
		if r.Findings[i].Kind == kind {
			n++
		}
	}
	return n
}

func projectFinding(pkg *Package, r result) (ProjectFinding, bool) {
	f := ProjectFinding{
		Kind: FindingVulnerable, ID: r.id, Aliases: r.aliases, Scope: pkg.Scope, Name: pkg.Name, Version: pkg.Version, Files: pkg.Files, Dev: pkg.Dev, Registry: pkg.Registry,
		Severity: r.severity, Score: r.score, FixedVersion: r.fixed, NoFix: r.fixState == FixNone, KnownExploited: r.exploited, Summary: r.summary, URL: r.url, Reasons: r.reasons,
	}
	if pkg.Source != pkg.Name {
		f.Source = pkg.Source
	}
	switch r.status {
	case StatusAffected, StatusNoFix:
	case StatusReview, StatusUnknown, StatusUnsupported:
		f.Kind, f.FixedVersion, f.NoFix = FindingUndecided, "", false
		return f, true
	default:
		return f, false
	}
	for _, s := range r.sources {
		if hostileID(s.Record) && s.Result == verdictAffected.String() && !s.Withdrawn {
			f.Kind, f.Severity, f.Score = FindingMalicious, "critical", 0
		}
	}
	return f, true
}

func (r *Report) addEPSS(d *PublicData, note func(DataFile)) {
	if _, err := d.Head("EPSS"); err != nil {
		return // never asked for
	}
	want := map[string]bool{}
	for i := range r.Findings {
		for _, id := range append([]string{r.Findings[i].ID}, r.Findings[i].Aliases...) {
			want[id] = true
		}
	}
	scores, head, err := d.epssFor(want)
	if err != nil {
		r.unchecked("", "%v, so the order is without it", err)
		return
	}
	note(head)
	for i := range r.Findings {
		f := &r.Findings[i]
		for _, id := range append([]string{f.ID}, f.Aliases...) {
			if s, ok := scores[id]; ok && (f.EPSS == nil || s.Chance > f.EPSS.Chance) {
				f.EPSS = &s
			}
		}
	}
}

var severityOrder = map[string]int{"critical": 5, "high": 4, "unknown": 3, "medium": 2, "low": 1}

// sort puts first what to fix first: hostile packages, weaknesses attacked now,
// then the chance of an attack, then how bad it is.
func (r *Report) sort() {
	rank := func(f *ProjectFinding) int {
		switch {
		case f.Kind == FindingMalicious:
			return 3
		case f.Kind == FindingUndecided:
			return 0
		case f.KnownExploited:
			return 2
		}
		return 1
	}
	// A finding without a chance takes the middle of its severity, so that the
	// order is the same whichever two are compared.
	middle := map[string]float64{"critical": .1, "high": .03, "unknown": .02, "medium": .01, "low": .001}
	chance := func(f *ProjectFinding) float64 {
		if f.EPSS != nil {
			return f.EPSS.Chance
		}
		return middle[f.Severity]
	}
	anyEPSS := slices.ContainsFunc(r.Findings, func(f ProjectFinding) bool { return f.EPSS != nil })
	slices.SortStableFunc(r.Findings, func(a, b ProjectFinding) int {
		if n := rank(&b) - rank(&a); n != 0 {
			return n
		}
		if anyEPSS {
			if n := cmp.Compare(chance(&b), chance(&a)); n != 0 {
				return n
			}
		}
		return cmp.Or(severityOrder[b.Severity]-severityOrder[a.Severity], cmp.Compare(b.Score, a.Score), strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.ID, b.ID))
	})
}

// Fails says whether a finding reaches the wanted level. A hostile package
// always does. A weakness whose severity nobody stated counts as high, because
// it must not pass in silence.
func (f ProjectFinding) Fails(level string) bool {
	if f.Kind == FindingMalicious {
		return true
	}
	if f.Kind == FindingUndecided {
		return false
	}
	have := severityOrder[f.Severity]
	if f.Severity == "unknown" {
		have = severityOrder["high"]
	}
	return have >= severityOrder[level]
}

// EcosystemName is the usual name of a scope, such as "PyPI" or "Debian 12".
func EcosystemName(scope string) string {
	head, release, _ := strings.Cut(scope, ":")
	name := osvNames[head]
	if name == "" {
		name = head
	}
	if release != "" {
		return fmt.Sprintf("%s %s", name, release)
	}
	return name
}
