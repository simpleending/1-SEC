package exposure

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Finding is the read model shared by the API, CLI and dashboard.
type Finding struct {
	ID               string        `json:"id"`
	Revision         string        `json:"revision"`
	Asset            string        `json:"asset"`
	AssetName        string        `json:"asset_name,omitempty"`
	Group            string        `json:"group,omitempty"`
	DeviceClass      string        `json:"device_class,omitempty"`
	AssetKind        string        `json:"asset_kind"`
	Origin           string        `json:"origin"`
	Format           string        `json:"format"`
	Label            string        `json:"label,omitempty"`
	Artifact         string        `json:"artifact,omitempty"`
	Component        Component     `json:"component"`
	Advisory         string        `json:"advisory"`
	Aliases          []string      `json:"aliases,omitempty"`
	Summary          string        `json:"summary,omitempty"`
	Severity         string        `json:"severity"`
	Score            float64       `json:"score,omitempty"`
	KnownExploited   bool          `json:"known_exploited"`
	Status           string        `json:"status"`
	LastStatus       string        `json:"last_status,omitempty"`
	Conflict         bool          `json:"conflict,omitempty"`
	Disputed         bool          `json:"disputed,omitempty"`
	FixState         string        `json:"fix_state"`
	FixedVersion     string        `json:"fixed_version,omitempty"`
	Mitigation       string        `json:"mitigation,omitempty"`
	RestartRequired  *bool         `json:"restart_required,omitempty"`
	OwnerReview      bool          `json:"owner_review,omitempty"`
	Reasons          []string      `json:"reasons"`
	Sources          []Source      `json:"sources"`
	URL              string        `json:"url,omitempty"`
	Published        string        `json:"published,omitempty"`
	Modified         string        `json:"modified,omitempty"`
	ObservedAt       time.Time     `json:"observed_at"`
	FirstSeen        *time.Time    `json:"first_seen,omitempty"`
	ResolvedAt       *time.Time    `json:"resolved_at,omitempty"`
	AdvisoryStale    bool          `json:"advisory_stale,omitempty"`
	Decision         *DecisionView `json:"decision,omitempty"`
	ExpiredDecision  bool          `json:"expired_decision,omitempty"`
	ReplacedDecision bool          `json:"replaced_decision,omitempty"`
	VEX              *VEXView      `json:"vex,omitempty"`
}

type DecisionView struct {
	State     string    `json:"state"`
	Reason    string    `json:"reason"`
	Actor     string    `json:"actor"`
	At        time.Time `json:"at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type FeedView struct {
	Name        string     `json:"name"`
	Authority   string     `json:"authority"`
	State       string     `json:"state"` // never_loaded, current, partial, stale
	GeneratedAt *time.Time `json:"generated_at,omitempty"`
	ImportedAt  *time.Time `json:"last_success,omitempty"`
	Records     int        `json:"records"`
	Rejected    int        `json:"rejected"`
	OutOfScope  int        `json:"out_of_scope"`
	Automatic   bool       `json:"automatic"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	Failures    int        `json:"failures"`
	Error       string     `json:"error,omitempty"`
}

type AssetView struct {
	AssetConfig
	State      string     `json:"state"` // fresh, partial, stale, not_reported
	Platform   string     `json:"platform,omitempty"`
	Artifact   string     `json:"artifact,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	Reports    int        `json:"reports"`
	Components int        `json:"components"`
	Open       int        `json:"open"`
}

type Summary struct {
	State      string         `json:"state"` // disabled, unavailable, empty, ready
	Error      string         `json:"error,omitempty"`
	AsOf       time.Time      `json:"as_of"`
	Tenant     string         `json:"tenant,omitempty"`
	StaleAfter int            `json:"stale_after_hours,omitempty"`
	Coverage   Coverage       `json:"coverage"`
	Status     map[string]int `json:"status"`
	Severity   map[string]int `json:"open_severity"`
	Exploited  int            `json:"open_known_exploited"`
	Open       int            `json:"open"`
	Decided    int            `json:"acknowledged_or_snoozed"`
	Affected   struct {
		Assets     int `json:"assets"`
		Components int `json:"components"`
	} `json:"affected"`
	Feeds      []FeedView  `json:"feeds"`
	Assets     []AssetView `json:"assets"`
	AssetTotal int         `json:"asset_total"`
	Local      *LocalView  `json:"local_inventory,omitempty"`
	// SensorRefused counts signed firmware reports that were not accepted.
	SensorRefused int64             `json:"sensor_reports_refused"`
	VEX           []VEXDocumentView `json:"vex,omitempty"`
	Notice        string            `json:"notice"`
}

type LocalView struct {
	Asset       string     `json:"asset"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// Coverage always starts from enrolled assets, so silence stays visible.
type Coverage struct {
	Enrolled       int `json:"enrolled"`
	Fresh          int `json:"fresh"`
	Partial        int `json:"partial"`
	Stale          int `json:"stale"`
	NotReported    int `json:"not_reported"`
	Components     int `json:"components"`
	Covered        int `json:"components_covered"`
	NoFeed         int `json:"components_no_feed"`
	VersionUnknown int `json:"components_version_unknown"`
	SkippedRows    int `json:"skipped_rows"`
}

const notice = "Results cover enrolled assets and loaded advisory snapshots only. No finding does not mean that an asset is secure."

// DisabledSummary is the answer when the feature is off or failed to open.
func DisabledSummary(state, message string) Summary {
	return Summary{State: state, Error: message, AsOf: time.Now().UTC(), Status: map[string]int{}, Severity: map[string]int{}, Feeds: []FeedView{}, Assets: []AssetView{}, Notice: notice}
}

var severityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1, "unknown": 0}

func (m *Manager) reportStale(r *report, now time.Time) bool {
	// A report from the future was made while a clock was wrong.
	return now.Sub(r.ObservedAt) > m.cfg.staleAfter() || !plausible(r.ObservedAt, now)
}

func (m *Manager) feedStale(f feedState, now time.Time) bool {
	return now.Sub(f.GeneratedAt) > m.cfg.feedStaleAfter() || !plausible(f.GeneratedAt, now)
}

func (m *Manager) status(w *row, now time.Time) string {
	if open(w.status) && m.reportStale(w.report, now) {
		return StatusStale
	}
	return w.status
}

func activeDecision(s *state, w *row, now time.Time) (d decision, active, expired, replaced bool) {
	d, ok := s.decisions[w.key]
	switch {
	case !ok:
	case !d.ExpiresAt.After(now):
		expired = true
	case d.Superseded || d.Finding != w.id || d.Material != w.material || w.exploited && !d.Exploited || severityRank[w.severity] > severityRank[d.Severity]:
		replaced = true
	default:
		active = true
	}
	return
}

// open means that a person still has something to review.
func open(status string) bool {
	return status == StatusAffected || status == StatusNoFix || status == StatusReview || status == StatusStale || status == StatusUnknown || status == StatusUnsupported
}

func confirmed(status string) bool { return status == StatusAffected || status == StatusNoFix }

func (m *Manager) finding(s *state, w *row, now time.Time) Finding {
	r := w.report
	f := Finding{ID: w.id, Revision: w.revision, Asset: w.asset.ID, AssetName: w.asset.Name, Group: w.asset.Group, AssetKind: w.asset.Kind, DeviceClass: w.asset.DeviceClass, Origin: r.Origin, Format: r.Format, Label: r.Label, Artifact: r.Artifact,
		Component: w.component, Advisory: w.result.id, Aliases: w.aliases, Summary: w.summary, Severity: w.severity, Score: w.score, KnownExploited: w.exploited,
		Status: m.status(w, now), Conflict: w.conflict, Disputed: w.disputed, FixState: w.fixState, FixedVersion: w.fixed, Mitigation: w.mitigation, RestartRequired: w.restart, OwnerReview: w.ownerReview,
		Reasons: w.reasons, Sources: w.sources, URL: w.url, Published: w.published, Modified: w.modified, ObservedAt: r.ObservedAt, ResolvedAt: w.resolved, VEX: w.vex}
	if f.Status != w.status {
		f.LastStatus = w.status
		f.Reasons = append(slices.Clone(f.Reasons), "The inventory is older than the freshness limit. The current state is unknown.")
	}
	if !w.firstSeen.IsZero() {
		at := w.firstSeen
		f.FirstSeen = &at
	}
	if f.Sources == nil {
		f.Sources = []Source{}
	}
	// Keep retired records in history, but do not let their feed clocks age a
	// current finding. If every source is retired, this is a historical view.
	hasCurrent := slices.ContainsFunc(w.sources, func(src Source) bool { return !src.Withdrawn })
	f.AdvisoryStale = slices.ContainsFunc(w.sources, func(src Source) bool {
		return (!hasCurrent || !src.Withdrawn) && m.feedStale(s.feeds[src.Feed], now)
	})
	d, active, expired, replaced := activeDecision(s, w, now)
	f.ExpiredDecision, f.ReplacedDecision = expired, replaced
	if active {
		f.Decision = &DecisionView{d.State, d.Reason, d.Actor, d.At, d.ExpiresAt}
	}
	return f
}

// Query filters a page. Limits are enforced here for every caller.
type Query struct {
	Status    string
	Severity  string
	Asset     string
	Group     string
	Text      string
	Review    string // open, decided or empty
	Exploited bool
	Sort      string
	Desc      bool
	Limit     int
	Offset    int
}

// Page is a bounded result with the total before paging.
type Page[T any] struct {
	State  string    `json:"state"`
	AsOf   time.Time `json:"as_of"`
	Total  int       `json:"total"`
	Offset int       `json:"offset"`
	Limit  int       `json:"limit"`
	Items  []T       `json:"items"`
}

// Sorts lists supported finding orders. Priority is the default.
var Sorts = []string{"priority", "severity", "asset", "component", "status", "advisory", "observed"}

func (q *Query) normalise() error {
	if q.Limit == 0 {
		q.Limit = 50
	}
	if q.Limit < 1 || q.Limit > 200 || q.Offset < 0 || q.Offset > maxFindings || len(q.Text) > 200 {
		return reject(ErrInput, "limit must be 1 to 200 and offset must not be negative")
	}
	if q.Sort == "" {
		q.Sort = "priority"
	}
	if !slices.Contains(Sorts, q.Sort) {
		return reject(ErrInput, "sort is unknown")
	}
	if q.Status != "" && !slices.Contains(Statuses, q.Status) {
		return reject(ErrInput, "status is unknown")
	}
	if _, ok := severityRank[q.Severity]; q.Severity != "" && !ok {
		return reject(ErrInput, "severity is unknown")
	}
	if q.Review != "" && q.Review != "open" && q.Review != "decided" {
		return reject(ErrInput, "review must be open or decided")
	}
	return nil
}

// Findings returns one filtered and sorted page.
func (m *Manager) Findings(q Query) (Page[Finding], error) {
	if err := q.normalise(); err != nil {
		return Page[Finding]{}, err
	}
	s, now := m.current.Load(), m.opts.Now().UTC()
	text := strings.ToLower(strings.TrimSpace(q.Text))
	type item struct {
		*row
		status string
	}
	var items []item
	for _, w := range s.rows {
		status := m.status(w, now)
		if q.Status != "" && status != q.Status || q.Severity != "" && w.severity != q.Severity || q.Asset != "" && w.asset.ID != q.Asset ||
			q.Group != "" && w.asset.Group != q.Group || q.Exploited && !w.exploited {
			continue
		}
		if q.Review != "" {
			_, active, _, _ := activeDecision(s, w, now)
			if active != (q.Review == "decided") || q.Review == "open" && !open(status) {
				continue
			}
		}
		if text != "" && !strings.Contains(strings.ToLower(w.component.Name+"\n"+w.component.Source+"\n"+w.result.id+"\n"+strings.Join(w.aliases, "\n")+"\n"+w.asset.ID+"\n"+w.asset.Name+"\n"+w.summary), text) {
			continue
		}
		items = append(items, item{w, status})
	}
	order := func(s string) int { return slices.Index(Statuses, s) }
	exploited := func(w *row) int {
		if w.exploited {
			return 1
		}
		return 0
	}
	slices.SortFunc(items, func(a, b item) int {
		n := 0
		switch q.Sort {
		case "priority":
			// Confirmed first, then known exploitation, then severity.
			n = cmp.Or(cmp.Compare(boolRank(confirmed(b.status)), boolRank(confirmed(a.status))), cmp.Compare(boolRank(open(b.status)), boolRank(open(a.status))),
				cmp.Compare(exploited(b.row), exploited(a.row)), cmp.Compare(severityRank[b.severity], severityRank[a.severity]), cmp.Compare(b.score, a.score))
		case "severity":
			n = cmp.Or(cmp.Compare(severityRank[b.severity], severityRank[a.severity]), cmp.Compare(b.score, a.score))
		case "asset":
			n = strings.Compare(a.asset.ID, b.asset.ID)
		case "component":
			n = strings.Compare(a.component.Name, b.component.Name)
		case "status":
			n = cmp.Compare(order(a.status), order(b.status))
		case "advisory":
			n = strings.Compare(a.result.id, b.result.id)
		case "observed":
			n = b.report.ObservedAt.Compare(a.report.ObservedAt)
		}
		if q.Desc {
			n = -n
		}
		return cmp.Or(n, strings.Compare(a.asset.ID, b.asset.ID), strings.Compare(a.component.Name, b.component.Name), strings.Compare(a.result.id, b.result.id), strings.Compare(a.id, b.id))
	})
	page := Page[Finding]{State: m.stateName(s), AsOf: now, Total: len(items), Offset: q.Offset, Limit: q.Limit, Items: []Finding{}}
	for i := q.Offset; i < len(items) && i < q.Offset+q.Limit; i++ {
		page.Items = append(page.Items, m.finding(s, items[i].row, now))
	}
	return page, nil
}

func boolRank(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ComponentView is one inventory entry, including components with no finding.
type ComponentView struct {
	Asset      string    `json:"asset"`
	AssetKind  string    `json:"asset_kind"`
	Origin     string    `json:"origin"`
	Format     string    `json:"format"`
	Label      string    `json:"label,omitempty"`
	Artifact   string    `json:"artifact,omitempty"`
	Component  Component `json:"component"`
	ObservedAt time.Time `json:"observed_at"`
	Stale      bool      `json:"stale"`
	Coverage   string    `json:"coverage"`
}

// Components returns one page of inventory. Filters by asset, group and text.
func (m *Manager) Components(q Query) (Page[ComponentView], error) {
	q.Sort = ""
	if err := q.normalise(); err != nil {
		return Page[ComponentView]{}, err
	}
	s, now := m.current.Load(), m.opts.Now().UTC()
	text := strings.ToLower(strings.TrimSpace(q.Text))
	keys := make([]string, 0, len(s.reports))
	for k, r := range s.reports {
		if (q.Asset == "" || r.Asset == q.Asset) && (q.Group == "" || m.assets[r.Asset].Group == q.Group) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	page := Page[ComponentView]{State: m.stateName(s), AsOf: now, Offset: q.Offset, Limit: q.Limit, Items: []ComponentView{}}
	for _, k := range keys {
		r := s.reports[k]
		for _, c := range r.Components {
			if text != "" && !strings.Contains(strings.ToLower(c.Name+"\n"+c.Source+"\n"+c.Scope), text) {
				continue
			}
			if page.Total >= q.Offset && len(page.Items) < q.Limit {
				page.Items = append(page.Items, ComponentView{r.Asset, m.assets[r.Asset].Kind, r.Origin, r.Format, r.Label, r.Artifact, c, r.ObservedAt, m.reportStale(r, now), s.matcher.coverage(c)})
			}
			page.Total++
		}
	}
	return page, nil
}

func (m *Manager) stateName(s *state) string {
	if len(s.reports) == 0 && len(s.feeds) == 0 {
		return "empty"
	}
	return "ready"
}

const maxAssetRows = 200

// Summary returns counts for the whole tenant and a bounded asset list.
func (m *Manager) Summary() Summary {
	s, now := m.current.Load(), m.opts.Now().UTC()
	out := Summary{State: m.stateName(s), AsOf: now, Tenant: m.cfg.Tenant, StaleAfter: int(m.cfg.staleAfter() / time.Hour), Status: map[string]int{}, Severity: map[string]int{}, Feeds: []FeedView{}, Assets: []AssetView{}, Notice: notice}
	for _, status := range Statuses {
		out.Status[status] = 0
	}
	for severity := range severityRank {
		out.Severity[severity] = 0
	}
	if m.vex != nil {
		out.VEX = m.vex.documents
	}
	openByAsset, assets, components := map[string]int{}, map[string]bool{}, map[string]bool{}
	for _, w := range s.rows {
		status := m.status(w, now)
		out.Status[status]++
		if confirmed(status) {
			assets[w.asset.ID] = true
			components[w.report.key()+"\x00"+w.component.identity()+"\x00"+w.component.Version] = true
		}
		if !open(status) {
			continue
		}
		if _, active, _, _ := activeDecision(s, w, now); active {
			out.Decided++
			continue
		}
		out.Open++
		openByAsset[w.asset.ID]++
		out.Severity[w.severity]++
		if w.exploited {
			out.Exploited++
		}
	}
	out.Affected.Assets, out.Affected.Components = len(assets), len(components)

	byAsset := map[string][]*report{}
	for _, r := range s.reports {
		byAsset[r.Asset] = append(byAsset[r.Asset], r)
		out.Coverage.Components += len(r.Components)
		out.Coverage.SkippedRows += r.Skipped + r.Unsupported
		for _, c := range r.Components {
			switch s.matcher.coverage(c) {
			case "covered":
				out.Coverage.Covered++
			case "no_feed":
				out.Coverage.NoFeed++
			default:
				out.Coverage.VersionUnknown++
			}
		}
	}
	out.Coverage.Enrolled = len(m.cfg.Assets)
	for _, a := range m.cfg.Assets {
		v := AssetView{AssetConfig: a, State: "not_reported", Open: openByAsset[a.ID]}
		for _, r := range byAsset[a.ID] {
			v.Reports++
			v.Components += len(r.Components)
			if r.Platform != "" {
				v.Platform = r.Platform
			}
			if r.Artifact != "" {
				v.Artifact = r.Artifact
			}
			// The oldest report decides. One fresh file cannot hide a stale one.
			if v.ObservedAt == nil || r.ObservedAt.Before(*v.ObservedAt) {
				at := r.ObservedAt
				v.ObservedAt = &at
			}
			switch {
			case m.reportStale(r, now):
				v.State = "stale"
			case v.State != "stale" && !r.Complete:
				v.State = "partial"
			case v.State == "not_reported":
				v.State = "fresh"
			}
		}
		switch v.State {
		case "fresh":
			out.Coverage.Fresh++
		case "partial":
			out.Coverage.Partial++
		case "stale":
			out.Coverage.Stale++
		default:
			out.Coverage.NotReported++
		}
		out.Assets = append(out.Assets, v)
	}
	out.AssetTotal, out.SensorRefused = len(out.Assets), m.sensorRefused.Load()
	slices.SortStableFunc(out.Assets, func(a, b AssetView) int {
		return cmp.Or(cmp.Compare(b.Open, a.Open), strings.Compare(a.ID, b.ID))
	})
	out.Assets = out.Assets[:min(len(out.Assets), maxAssetRows)]

	m.pollMu.Lock()
	defer m.pollMu.Unlock()
	for _, f := range m.cfg.Feeds {
		v := FeedView{Name: f.Name, Authority: f.Authority, State: "never_loaded", Automatic: f.Path != "" || f.Source != "", Records: s.records[f.Name]}
		if st, ok := s.feeds[f.Name]; ok {
			generated, imported := st.GeneratedAt, st.ImportedAt
			v.GeneratedAt, v.ImportedAt, v.Rejected, v.OutOfScope = &generated, &imported, st.Rejected, st.OutOfScope
			v.Records += len(st.Exploited)
			switch {
			case m.feedStale(st, now):
				v.State = "stale"
			case !st.Complete:
				v.State = "partial"
			default:
				v.State = "current"
			}
		}
		if p, ok := m.polls[f.Name]; ok {
			v.LastAttempt, v.NextAttempt, v.Failures, v.Error = pointer(p.last), pointer(p.next), p.failures, p.message
		}
		out.Feeds = append(out.Feeds, v)
	}
	if m.cfg.Local.Enabled {
		out.Local = &LocalView{Asset: m.cfg.Local.Asset, LastAttempt: pointer(m.local.last), NextAttempt: pointer(m.local.next), Error: m.local.message}
	}
	return out
}

func pointer(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
