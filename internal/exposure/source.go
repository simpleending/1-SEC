package exposure

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Public sources that a feed can name instead of a local file.
const (
	SourceOSV = "osv"
	SourceKEV = "kev"
)

func validateSource(f FeedConfig) error {
	switch f.Source {
	case "":
		return nil
	case SourceOSV:
		if f.Authority != AuthorityAggregator {
			return errors.New("source osv needs authority aggregator")
		}
		for _, e := range f.Ecosystems {
			if osvName(feedScope(e)) == "" {
				return fmt.Errorf("source osv has no data for %q here", e)
			}
		}
	case SourceKEV:
		if f.Authority != AuthorityExploited {
			return errors.New("source kev needs authority exploited_catalog")
		}
	default:
		return errors.New("source must be osv or kev")
	}
	if f.Path != "" {
		return errors.New("source and path cannot be used together")
	}
	if f.RefreshMinutes != 0 && f.RefreshMinutes < 60 {
		return errors.New("refresh_minutes must be 60 or more for a public source")
	}
	return nil
}

// runSources keeps the feeds with a public source current. A large file takes
// its time, so this never holds up reports and alerts.
func (m *Manager) runSources(ctx context.Context) {
	if !slices.ContainsFunc(m.cfg.Feeds, func(f FeedConfig) bool { return f.Source != "" }) {
		return
	}
	data := OpenPublicData(filepath.Join(m.dir, "public"), nil)
	data.now = m.opts.Now
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			m.refreshSources(ctx, data)
			timer.Reset(time.Minute)
		}
	}
}

// refreshSources fetches what is due. The advisories are read again as well
// when a report named new packages, because only those of known packages are kept.
func (m *Manager) refreshSources(ctx context.Context, data *PublicData) {
	for _, f := range m.cfg.Feeds {
		if f.Source == "" {
			continue
		}
		names, want := []string{"KEV"}, map[string]map[string]bool(nil)
		if f.Source == SourceOSV {
			names, want = m.reportedPackages(f.Ecosystems)
		}
		seen := digest(fmt.Sprint(want)) // maps print in sorted order
		m.pollMu.Lock()
		p := m.polls[f.Name]
		m.pollMu.Unlock()
		if m.opts.Now().Before(p.next) && (p.seen == seen || p.failures > 0) {
			continue
		}
		interval := 24 * time.Hour
		if f.RefreshMinutes > 0 {
			interval = time.Duration(f.RefreshMinutes) * time.Minute
		}
		p = m.attempt(p, interval, func() error {
			if len(names) == 0 {
				return nil // no report names a package that this source knows
			}
			var due []string
			for _, name := range names {
				if head, err := data.Head(name); err != nil || m.opts.Now().Sub(head.FetchedAt) >= interval-time.Minute || head.FetchedAt.After(m.opts.Now()) {
					due = append(due, name)
				}
			}
			// The older files stay usable when a download fails.
			failed := error(nil)
			if len(due) > 0 {
				failed = data.Update(ctx, due)
			}
			snapshot, err := readSource(f, data, names, want)
			if err == nil {
				_, err = m.importSnapshot(f, snapshot)
			}
			return errors.Join(failed, err)
		})
		p.seen = seen
		m.pollMu.Lock()
		m.polls[f.Name] = p
		m.pollMu.Unlock()
	}
}

// reportedPackages lists the OSV files that the reports need, and the packages
// wanted from each.
func (m *Manager) reportedPackages(ecosystems []string) (names []string, want map[string]map[string]bool) {
	want = map[string]map[string]bool{}
	for _, r := range m.current.Load().reports {
		for _, c := range r.Components {
			name := osvName(c.Scope)
			if name == "" || strings.HasSuffix(c.Scope, ":") || len(ecosystems) > 0 && !scopeCovered(ecosystems, c.Scope) {
				continue
			}
			if want[name] == nil {
				want[name] = map[string]bool{}
				names = append(names, name)
			}
			for _, key := range packageKeys(c) {
				want[name][key] = true
			}
		}
	}
	slices.Sort(names)
	return names, want
}

func readSource(f FeedConfig, data *PublicData, names []string, want map[string]map[string]bool) (*parsedSnapshot, error) {
	out := &parsedSnapshot{feed: f.Name, complete: true, retired: map[string]time.Time{}}
	text := []string{digest(fmt.Sprint(want))}
	note := func(head DataFile, made time.Time) {
		if out.generated.IsZero() || made.Before(out.generated) {
			out.generated = made // as old as its oldest part
		}
		out.rejected += head.Rejected
		text = append(text, head.Name, head.FetchedAt.String())
	}
	if f.Source == SourceKEV {
		list, head, err := data.exploited()
		if err != nil {
			return nil, err
		}
		note(head, head.Made)
		for id := range list {
			out.exploited = append(out.exploited, id)
		}
		slices.Sort(out.exploited)
	}
	seen := map[string]bool{}
	for _, name := range names {
		if f.Source != SourceOSV {
			break
		}
		found, head, err := data.advisories(name, want[name], maxAdvisories-len(out.records))
		if err != nil {
			return nil, err
		}
		note(head, head.FetchedAt)
		for _, a := range found {
			a.Feed = f.Name
			if seen[a.ID] { // one advisory for packages of two systems stands in both files
				i := slices.IndexFunc(out.records, func(b Advisory) bool { return b.ID == a.ID })
				out.records[i].Affected = append(out.records[i].Affected, a.Affected...)
				continue
			}
			seen[a.ID] = true
			out.records = append(out.records, a)
		}
	}
	out.digest = digest(text...)
	return out, nil
}
