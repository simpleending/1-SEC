package exposure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SnapshotFormat wraps records in the public OSV schema together with optional
// vendor statements. The feed name selects locally configured authority.
const SnapshotFormat = "onesec.advisory-snapshot/1"

type snapshotDocument struct {
	Format      string            `json:"format"`
	Feed        string            `json:"feed"`
	GeneratedAt time.Time         `json:"generated_at"`
	Complete    bool              `json:"complete"`
	Advisories  []json.RawMessage `json:"advisories"`
	Statements  []json.RawMessage `json:"statements"`
}

type osvRecord struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Published time.Time  `json:"published"`
	Withdrawn *time.Time `json:"withdrawn"`
	Aliases   []string   `json:"aliases"`
	Upstream  []string   `json:"upstream"`
	Summary   string     `json:"summary"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Versions          []string `json:"versions"`
		EcosystemSpecific struct {
			ReleaseTrain string          `json:"release_train"`
			Imports      json.RawMessage `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity any  `json:"severity"`
		Disputed bool `json:"disputed"`
	} `json:"database_specific"`
}

// statementRecord carries an explicit vendor position on one package.
type statementRecord struct {
	ID              string    `json:"id"`
	Ecosystem       string    `json:"ecosystem"`
	Package         string    `json:"package"`
	ReleaseTrain    string    `json:"release_train"`
	Versions        []string  `json:"versions"`
	Status          string    `json:"status"`
	Justification   string    `json:"justification"`
	Mitigation      string    `json:"mitigation"`
	RestartRequired *bool     `json:"restart_required"`
	OwnerReview     bool      `json:"owner_review"`
	Modified        time.Time `json:"modified"`
	URL             string    `json:"url"`
}

type rangeEvent struct {
	Kind    string `json:"k"`
	Version string `json:"v"`
}

type affectedPackage struct {
	Scope    string         `json:"scope"`
	Name     string         `json:"name"`
	Train    string         `json:"train,omitempty"`
	Versions []string       `json:"versions,omitempty"`
	Ranges   [][]rangeEvent `json:"ranges,omitempty"`
	// Opaque marks source-commit ranges that no installed version can answer.
	Opaque bool `json:"opaque,omitempty"`
	// Imports are the weak parts that a Go advisory names.
	Imports []weakImport `json:"imports,omitempty"`
}

// Advisory is the bounded, normalised form kept on disk.
type Advisory struct {
	ID        string            `json:"id"`
	Feed      string            `json:"feed"`
	Aliases   []string          `json:"aliases,omitempty"`
	Upstream  []string          `json:"upstream,omitempty"`
	Summary   string            `json:"summary,omitempty"`
	Severity  string            `json:"severity,omitempty"`
	Score     float64           `json:"score,omitempty"`
	Published time.Time         `json:"published"`
	Modified  time.Time         `json:"modified"`
	Withdrawn *time.Time        `json:"withdrawn,omitempty"`
	Unlisted  *time.Time        `json:"unlisted,omitempty"`
	Disputed  bool              `json:"disputed,omitempty"`
	URL       string            `json:"url,omitempty"`
	Affected  []affectedPackage `json:"affected,omitempty"`

	// Statement fields. Status is empty for an ordinary advisory.
	Status          string `json:"status,omitempty"`
	Justification   string `json:"justification,omitempty"`
	Mitigation      string `json:"mitigation,omitempty"`
	RestartRequired *bool  `json:"restart_required,omitempty"`
	OwnerReview     bool   `json:"owner_review,omitempty"`

	dropped bool // some of the named packages are outside supported ecosystems
}

type parsedSnapshot struct {
	feed       string
	generated  time.Time
	complete   bool
	records    []Advisory
	exploited  []string
	rejected   int
	duplicates int
	outOfScope int
	retired    map[string]time.Time // records that no longer name a supported package
	digest     string
}

var advisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{1,127}$`)
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func decodeOne(data []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(out); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("document has trailing data")
	}
	return nil
}

func plausible(t, now time.Time) bool {
	return !t.IsZero() && t.Year() >= 1990 && !t.After(now.Add(5*time.Minute))
}

// parseSnapshot rejects a broken envelope. A broken record is counted and
// leaves the feed marked partial, so an omission is never silent.
func parseSnapshot(data []byte, feed FeedConfig, now time.Time) (*parsedSnapshot, error) {
	if len(data) > MaxDocument {
		return nil, errors.New("advisory snapshot is too large")
	}
	if feed.Authority == AuthorityExploited {
		return parseExploited(data, feed, now)
	}
	var doc snapshotDocument
	if err := decodeOne(data, &doc); err != nil {
		return nil, errors.New("advisory snapshot is not valid JSON")
	}
	if doc.Format != SnapshotFormat {
		return nil, fmt.Errorf("advisory snapshot format must be %s", SnapshotFormat)
	}
	if doc.Feed != feed.Name {
		return nil, errors.New("advisory snapshot names a different feed")
	}
	if !plausible(doc.GeneratedAt, now) {
		return nil, errors.New("advisory snapshot generated_at is missing or in the future")
	}
	if len(doc.Advisories)+len(doc.Statements) > maxAdvisories {
		return nil, errors.New("advisory snapshot has too many records")
	}
	out := &parsedSnapshot{feed: feed.Name, generated: doc.GeneratedAt.UTC(), complete: doc.Complete, digest: digest(string(data)), retired: map[string]time.Time{}}
	seen := make(map[string]int, len(doc.Advisories))
	add := func(a Advisory, ok bool) {
		if !ok {
			out.rejected++
			return
		}
		if len(feed.Ecosystems) > 0 {
			kept := a.Affected[:0]
			for _, p := range a.Affected {
				if scopeCovered(feed.Ecosystems, p.Scope) {
					kept = append(kept, p)
				}
			}
			a.Affected = kept
		}
		if len(a.Affected) == 0 && a.Withdrawn == nil {
			out.outOfScope++
			out.retired[a.ID] = a.Modified
			return
		}
		if a.dropped {
			out.outOfScope++
		}
		if i, ok := seen[a.ID]; ok {
			out.duplicates++
			if a.Modified.After(out.records[i].Modified) {
				out.records[i] = a
			}
			return
		}
		seen[a.ID] = len(out.records)
		out.records = append(out.records, a)
	}
	for _, raw := range doc.Advisories {
		add(parseOSV(raw, feed.Name, now))
	}
	for _, raw := range doc.Statements {
		add(parseStatement(raw, feed.Name, now))
	}
	if out.rejected > 0 {
		out.complete = false
	}
	return out, nil
}

// parseExploited reads the public CISA catalogue JSON. Only identifiers are kept.
func parseExploited(data []byte, feed FeedConfig, now time.Time) (*parsedSnapshot, error) {
	var doc struct {
		Released        time.Time `json:"dateReleased"`
		Count           *int      `json:"count"`
		Vulnerabilities []struct {
			ID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := decodeOne(data, &doc); err != nil || doc.Vulnerabilities == nil {
		return nil, errors.New("exploited catalogue is not valid JSON")
	}
	if !plausible(doc.Released, now) {
		return nil, errors.New("exploited catalogue dateReleased is missing or in the future")
	}
	if len(doc.Vulnerabilities) > maxAdvisories {
		return nil, errors.New("exploited catalogue has too many records")
	}
	out := &parsedSnapshot{feed: feed.Name, generated: doc.Released.UTC(), digest: digest(string(data)), exploited: []string{}}
	for _, v := range doc.Vulnerabilities {
		if !cveID.MatchString(v.ID) {
			out.rejected++
			continue
		}
		out.exploited = append(out.exploited, v.ID)
	}
	slices.Sort(out.exploited)
	before := len(out.exploited)
	out.exploited = slices.Compact(out.exploited)
	out.duplicates = before - len(out.exploited)
	out.complete = out.rejected == 0 && doc.Count != nil && *doc.Count == len(doc.Vulnerabilities)
	return out, nil
}

func identifiers(in []string, self string) ([]string, bool) {
	if len(in) > 4096 {
		return nil, false
	}
	var out []string
	for _, id := range in {
		if !advisoryID.MatchString(id) {
			return nil, false
		}
		if id != self {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), true
}

func parseOSV(raw []byte, feed string, now time.Time) (Advisory, bool) {
	var r osvRecord
	if decodeOne(raw, &r) != nil || !advisoryID.MatchString(r.ID) || !plausible(r.Modified, now) || !r.Published.IsZero() && !plausible(r.Published, now) ||
		len(r.Affected) > 4096 || len(r.References) > 16384 { // one kernel notice of Red Hat has 3000 references
		return Advisory{}, false
	}
	a := Advisory{ID: r.ID, Feed: feed, Summary: clean(r.Summary, 240), Published: r.Published.UTC(), Modified: r.Modified.UTC(), Disputed: r.DatabaseSpecific.Disputed}
	var ok bool
	if a.Aliases, ok = identifiers(r.Aliases, r.ID); !ok || len(a.Aliases) > 32 {
		return a, false
	}
	if a.Upstream, ok = identifiers(r.Upstream, r.ID); !ok {
		return a, false
	}
	if r.Withdrawn != nil {
		if !plausible(*r.Withdrawn, now) {
			return a, false
		}
		w := r.Withdrawn.UTC()
		a.Withdrawn = &w
	}
	a.Severity, a.Score = "unknown", 0
	for _, s := range r.Severity {
		if score, ok := cvss3(s.Score); ok && (s.Type == "CVSS_V3") {
			a.Score, a.Severity = score, severityBand(score)
		} else if s.Type == "Ubuntu" && a.Severity == "unknown" {
			a.Severity = severityName(s.Score)
		}
	}
	if s, _ := r.DatabaseSpecific.Severity.(string); a.Severity == "unknown" {
		a.Severity = severityName(s)
	}
	for _, ref := range r.References {
		if link := safeLink(ref.URL); link != "" && (a.URL == "" || ref.Type == "ADVISORY") {
			a.URL = link
			if ref.Type == "ADVISORY" {
				break
			}
		}
	}
	for _, p := range r.Affected {
		scope := advisoryScope(p.Package.Ecosystem)
		if scope == "" {
			a.dropped = true // Reported by the importer as outside supported ecosystems.
			continue
		}
		pkg := affectedPackage{Scope: scope, Name: packageName(scope, p.Package.Name), Train: p.EcosystemSpecific.ReleaseTrain}
		if !token(pkg.Name, 256) || pkg.Train != "" && !token(pkg.Train, 128) || len(p.Versions) > 20000 || len(p.Ranges) > 256 {
			return a, false
		}
		for _, v := range p.Versions {
			if !token(v, 256) {
				return a, false
			}
		}
		pkg.Versions = p.Versions
		if scope == "go" {
			pkg.Imports = goImports(p.EcosystemSpecific.Imports)
		}
		for _, rng := range p.Ranges {
			if rng.Type == "GIT" {
				pkg.Opaque = true
				continue
			}
			if rng.Type != "ECOSYSTEM" && rng.Type != "SEMVER" || len(rng.Events) == 0 || len(rng.Events) > 1024 {
				return a, false
			}
			var events []rangeEvent
			introduced := false
			for _, e := range rng.Events {
				if len(e) != 1 {
					return a, false
				}
				for k, v := range e {
					switch k {
					case "introduced":
						introduced = true
					case "fixed", "last_affected", "limit":
					default:
						return a, false
					}
					if !token(v, 256) {
						return a, false
					}
					events = append(events, rangeEvent{k, v})
				}
			}
			if !introduced {
				return a, false
			}
			pkg.Ranges = append(pkg.Ranges, events)
		}
		if len(pkg.Versions) == 0 && len(pkg.Ranges) == 0 {
			pkg.Opaque = true
		}
		a.Affected = append(a.Affected, pkg)
	}
	return a, true
}

var statementStates = map[string]bool{
	"not_affected": true, "affected": true, "under_investigation": true, "will_not_fix": true, "no_fix_available": true, "mitigation": true, "disputed": true,
}

func parseStatement(raw []byte, feed string, now time.Time) (Advisory, bool) {
	var r statementRecord
	scopeOK := decodeOne(raw, &r) == nil
	scope := advisoryScope(r.Ecosystem)
	name := packageName(scope, r.Package)
	if !scopeOK || scope == "" || !advisoryID.MatchString(r.ID) || !token(name, 256) || !statementStates[r.Status] || !plausible(r.Modified, now) || len(r.Versions) > 20000 || r.ReleaseTrain != "" && !token(r.ReleaseTrain, 128) {
		return Advisory{}, false
	}
	for _, v := range r.Versions {
		if !token(v, 256) {
			return Advisory{}, false
		}
	}
	a := Advisory{
		ID: "statement:" + digest(feed, r.ID, scope, name, r.ReleaseTrain, strings.Join(r.Versions, "\x00")), Feed: feed, Upstream: []string{r.ID},
		Modified: r.Modified.UTC(), Status: r.Status, Justification: clean(r.Justification, 400), Mitigation: clean(r.Mitigation, 600),
		RestartRequired: r.RestartRequired, OwnerReview: r.OwnerReview, URL: safeLink(r.URL),
		Affected: []affectedPackage{{Scope: scope, Name: name, Train: r.ReleaseTrain, Versions: r.Versions}},
	}
	// Explicit evidence needs its stated basis.
	if a.Status == "not_affected" && a.Justification == "" || a.Status == "mitigation" && a.Mitigation == "" {
		return a, false
	}
	return a, true
}

func severityName(s string) string {
	switch s = strings.ToLower(s); s {
	case "critical", "high", "medium", "low", "none":
		return s
	case "moderate":
		return "medium"
	case "important":
		return "high"
	case "negligible":
		return "low"
	}
	return "unknown"
}

func severityBand(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "none"
}

// cvss3 calculates the base score defined by the FIRST CVSS 3.1 specification.
func cvss3(vector string) (float64, bool) {
	if n, err := strconv.ParseFloat(vector, 64); err == nil {
		return n, n >= 0 && n <= 10
	}
	rest, ok := strings.CutPrefix(vector, "CVSS:3.1/")
	if !ok {
		if rest, ok = strings.CutPrefix(vector, "CVSS:3.0/"); !ok {
			return 0, false
		}
	}
	m := map[string]string{}
	for _, part := range strings.Split(rest, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || m[k] != "" {
			return 0, false
		}
		m[k] = v
	}
	changed := m["S"] == "C"
	table := map[string]map[string]float64{
		"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
		"PR": {"N": .85, "L": .62, "H": .27}, "UI": {"N": .85, "R": .62},
		"C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0},
	}
	if changed {
		table["PR"] = map[string]float64{"N": .85, "L": .68, "H": .5}
	}
	v := map[string]float64{}
	for k, values := range table {
		if v[k], ok = values[m[k]]; !ok {
			return 0, false
		}
	}
	if m["S"] != "U" && !changed {
		return 0, false
	}
	iss := 1 - (1-v["C"])*(1-v["I"])*(1-v["A"])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	score := impact + 8.22*v["AV"]*v["AC"]*v["PR"]*v["UI"]
	if changed {
		score *= 1.08
	}
	n := int(math.Round(math.Min(score, 10) * 100000))
	if n%10000 != 0 {
		n = (n/10000 + 1) * 10000
	}
	return float64(n) / 100000, true
}
