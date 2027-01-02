// Package filecheck reads deployment files and finds dangerous settings before
// they are used: Kubernetes YAML, Dockerfiles, Docker Compose files, CloudFormation
// templates, Terraform source files and Terraform plans. It starts no program and uses no network. A value that is
// filled in later is unknown, never a pass.
package filecheck

import (
	"cmp"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	Pass    = "pass"
	Fail    = "fail"
	Unknown = "unknown"
	// Skipped is a fail or an unknown that a comment with a reason accepted.
	Skipped = "skipped"

	High   = "high"
	Medium = "medium"
	Low    = "low"

	// Format names the JSON form of a Report. --new-only accepts no other.
	Format = "1sec-file-check/1"

	maxFindings = 10_000
	maxNotes    = 10_000
)

// maxTime is for a whole run. What is left then is reported as not checked.
var maxTime = 2 * time.Minute

// Severities lists the severities, the worst first.
var Severities = []string{High, Medium, Low}

// Finding is one check that failed or could not be decided.
type Finding struct {
	Check    string `json:"check"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Resource string `json:"resource"`
	Detail   string `json:"detail"`
	Why      string `json:"why"`
	Fix      string `json:"fix"`
	// Standard is the level of the Kubernetes Pod Security Standards that asks for it.
	Standard string `json:"standard,omitempty"`
	Reason   string `json:"reason,omitempty"` // of a skip
	System   bool   `json:"system,omitempty"` // belongs to the cluster itself
}

// Note is something that was not read or not understood.
type Note struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	Text string `json:"text"`
	// Incomplete is set when the check should have read it and could not.
	Incomplete bool `json:"incomplete,omitempty"`
}

// Counts are the results of one check, or of all.
type Counts struct {
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
	Skipped int `json:"skipped"`
}

// Report is the result of one run.
type Report struct {
	Format   string            `json:"format"`
	Made     time.Time         `json:"made_at,omitzero"`
	NewOnly  bool              `json:"new_only,omitempty"`
	Cluster  bool              `json:"cluster,omitempty"` // objects of a running cluster, not files
	GitHub   string            `json:"github,omitempty"`  // the repository whose settings these are
	Read     map[string]int    `json:"read"`              // files or objects by kind
	Other    int               `json:"other"`             // files that are no deployment file
	Notes    []Note            `json:"notes"`
	Findings []Finding         `json:"findings"`
	Checks   map[string]Counts `json:"checks"`
	Summary  Counts            `json:"summary"`
	System   Counts            `json:"system"` // of the cluster itself, not part of Summary
	Dropped  int               `json:"dropped,omitempty"`
}

// Incomplete says that something which belongs to the check was not read.
func (r *Report) Incomplete() bool {
	return r.Dropped > 0 || slices.ContainsFunc(r.Notes, func(n Note) bool { return n.Incomplete })
}

// Failed counts the failed checks of this severity or worse. Those of the
// cluster itself do not count.
func (r *Report) Failed(severity string) (n int) {
	for _, f := range r.Findings {
		if f.Status == Fail && !f.System && slices.Index(Severities, f.Severity) <= slices.Index(Severities, severity) {
			n++
		}
	}
	return n
}

type check struct {
	id, severity, standard string
	title, why, fix        string
	on                     []string // levels and kinds; a * stands for any text
	run                    func(*target) outcome
}

// target is one thing to check: a container, a pod, another object, a line of a
// Dockerfile or a cloud resource.
type target struct {
	level     string
	kind      string
	name      string // as shown
	namespace string
	v         *value // the part with the settings
	pod       *value // only for a pod and its containers
	volumes   *value // the named volumes of a Compose file
	block     *value // the lines that a skip comment must stand in
	src       *source
	scan      *scan
	system    bool
	ins       *instruction
	docker    *dockerfile
	terraform bool
	written   bool   // from a source file, where the defaults of the provider are not seen
	perhaps   bool   // count or for_each decides if it is made
	once      string // the same finding with this key is reported once
}

// outcome of one check on one target. An empty status means it does not apply.
type outcome struct {
	status, detail string
	line           int
}

func pass() outcome { return outcome{status: Pass} }
func fail(at *value, format string, a ...any) outcome {
	return outcome{Fail, fmt.Sprintf(format, a...), at.where()}
}
func unknown(at *value, format string, a ...any) outcome {
	return outcome{Unknown, fmt.Sprintf(format, a...), at.where()}
}

func (v *value) where() int {
	if v == nil {
		return 0
	}
	return v.line
}

// tally joins the parts of one check: one bad part is a fail, else one unclear
// part is unknown, else it is a pass.
type tally struct{ bad, open parts }

// parts are different texts about one check. Only some are shown.
type parts struct {
	shown []string
	seen  map[string]bool
	line  int // of the first
	more  bool
}

const (
	shownParts = 6
	maxParts   = 1000
)

func (p *parts) add(at *value, format string, a []any) {
	s := fmt.Sprintf(format, a...)
	switch {
	case p.seen[s]:
		return
	case p.seen == nil:
		p.seen, p.line = map[string]bool{}, at.where()
	case len(p.seen) >= maxParts:
		p.more = true
		return
	}
	p.seen[s] = true
	if len(p.shown) < shownParts {
		p.shown = append(p.shown, s)
	}
}

func (p *parts) String() string {
	s := strings.Join(p.shown, "; ")
	switch n := len(p.seen) - len(p.shown); {
	case p.more:
		s += fmt.Sprintf("; and more than %d more", n)
	case n > 0:
		s += fmt.Sprintf("; and %d more", n)
	}
	return s
}

func (t *tally) fail(at *value, format string, a ...any)    { t.bad.add(at, format, a) }
func (t *tally) unknown(at *value, format string, a ...any) { t.open.add(at, format, a) }

func (t *tally) result() outcome {
	switch {
	case t.bad.seen != nil:
		return outcome{Fail, t.bad.String(), t.bad.line}
	case t.open.seen != nil:
		return outcome{Unknown, t.open.String(), t.open.line}
	}
	return pass()
}

// clip keeps a text from a file to one short line without control characters.
func clip(s string, limit int) string {
	s = printable(s, ' ')
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit-3], "") + "..."
	}
	return s
}

// printable replaces what a terminal or a build log takes for an order: control
// characters, signs that turn the direction of a text, and the start of a command of
// GitHub Actions.
func printable(s string, with rune) string {
	s = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return with
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	return strings.ReplaceAll(s, "##[", "# #[")
}

// shownName is the name of a file for people.
func shownName(name string) string { return printable(filepath.ToSlash(name), '\uFFFD') }

func table() []check {
	return slices.Concat(podChecks, kubeChecks, dockerChecks, composeChecks, cloudChecks)
}

// IDs returns the ID of every check.
func IDs() []string {
	var ids []string
	for _, c := range table() {
		ids = append(ids, c.id)
	}
	return ids
}

// Rule is what a check is about, for a report format that lists its rules.
type Rule struct{ ID, Severity, Title, Why, Fix string }

// Rules returns every check.
func Rules() []Rule {
	var out []Rule
	for _, c := range table() {
		out = append(out, Rule{c.id, c.severity, c.title, c.why, c.fix})
	}
	return out
}

func applies(c *check, t *target) bool {
	return slices.ContainsFunc(c.on, func(on string) bool {
		if on == t.level || on == t.kind {
			return true
		}
		ok, _ := path.Match(on, t.kind)
		return ok && strings.Contains(on, "*")
	})
}

// scan is one run over files or over the objects of a cluster.
type scan struct {
	checks  []check
	report  *Report
	index   index
	objects []*object
	values  int // kept in objects
	seen    map[string]bool
	strong  map[string]answer // roles by namespace and name
	end     time.Time
	late    int // targets that the time did not reach

	terraformFolders map[string]*terraformFolder
	sourceValues     int // kept of Terraform source files
}

func newScan() *scan {
	return &scan{
		checks: table(),
		report: &Report{Format: Format, Read: map[string]int{}, Notes: []Note{}, Findings: []Finding{}, Checks: map[string]Counts{}},
		index:  index{objects: map[string]*object{}, policies: map[string]bool{}, busy: map[string]bool{}},
		seen:   map[string]bool{},
		strong: map[string]answer{},
		end:    time.Now().Add(maxTime),

		terraformFolders: map[string]*terraformFolder{},
	}
}

func (s *scan) note(file string, line int, incomplete bool, format string, a ...any) {
	if len(s.report.Notes) >= maxNotes {
		s.report.Dropped++
		return
	}
	s.report.Notes = append(s.report.Notes, Note{file, line, clip(fmt.Sprintf(format, a...), 300), incomplete})
}

func (s *scan) timeUp() bool { return time.Now().After(s.end) }

// run does every check that applies to the target.
func (s *scan) run(t *target) {
	if s.timeUp() {
		s.late++
		return
	}
	t.scan = s
	for i := range s.checks {
		c := &s.checks[i]
		if !applies(c, t) {
			continue
		}
		o := c.run(t)
		if t.perhaps && o.status == Fail {
			o.status, o.detail = Unknown, o.detail+", and count or for_each decides if it is made"
		}
		if o.status != "" {
			s.add(c, t, o)
		}
	}
}

func (s *scan) add(c *check, t *target, o outcome) {
	if t.once != "" {
		key := t.once + "\x00" + c.id + "\x00" + o.status + "\x00" + o.detail
		if s.seen[key] {
			return
		}
		s.seen[key] = true
	}
	counts, total := s.report.Checks[c.id], &s.report.Summary
	if t.system {
		total = &s.report.System
	}
	if o.status == Pass {
		counts.Pass++
		total.Pass++
		s.report.Checks[c.id] = counts
		return
	}
	f := Finding{Check: c.id, Status: o.status, Severity: c.severity, Title: c.title, Line: o.line, Resource: clip(t.name, 200),
		Detail: clip(o.detail, 400), Why: c.why, Fix: c.fix, Standard: c.standard, System: t.system}
	if t.src != nil {
		f.File = t.src.name
		if f.Line == 0 {
			f.Line = t.block.where()
		}
		f.Reason = t.src.skip(c.id, t.block)
	} else {
		f.Line = 0
	}
	switch {
	case f.Reason != "":
		f.Status = Skipped
		counts.Skipped++
		total.Skipped++
	case o.status == Fail:
		counts.Fail++
		total.Fail++
	default:
		counts.Unknown++
		total.Unknown++
	}
	s.report.Checks[c.id] = counts
	if len(s.report.Findings) >= maxFindings {
		s.report.Dropped++
		return
	}
	s.report.Findings = append(s.report.Findings, f)
}

// finish checks the kept objects, which can depend on each other, and sorts.
func (s *scan) finish() *Report {
	s.terraformSources()
	for _, o := range s.objects {
		s.runObject(o)
	}
	if s.late > 0 {
		s.report.Dropped += s.late
		s.report.Notes = append(s.report.Notes, Note{Text: fmt.Sprintf("the time limit of %v is reached: %d resources or lines are not checked. Check parts of the folder on their own", maxTime, s.late), Incomplete: true})
	}
	sortFindings(s.report.Findings)
	slices.SortStableFunc(s.report.Notes, func(a, b Note) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	return s.report
}

func sortFindings(list []Finding) {
	status := []string{Fail, Unknown, Skipped}
	slices.SortStableFunc(list, func(a, b Finding) int {
		if a.System != b.System {
			if a.System {
				return 1
			}
			return -1
		}
		return cmp.Or(
			cmp.Compare(slices.Index(status, a.Status), slices.Index(status, b.Status)),
			cmp.Compare(slices.Index(Severities, a.Severity), slices.Index(Severities, b.Severity)),
			cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Check, b.Check), cmp.Compare(a.Resource, b.Resource))
	})
}
