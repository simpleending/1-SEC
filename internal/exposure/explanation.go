package exposure

import (
	"slices"
	"strings"
)

// ExplanationEvidence is a local, ephemeral view. API callers may never supply
// their own advisory/source or override an authority. Old admission expires on
// any snapshot change, including source withdrawal, or either stale transition.
func (m *Manager) ExplanationEvidence(tenant, id, rev string, allowed func(string) bool) (Finding, Advisory, func() bool, error) {
	if m == nil || tenant == "" || m.cfg.Tenant != tenant || len(id) == 0 || len(id) > 128 || len(rev) == 0 || len(rev) > 128 || allowed == nil {
		return Finding{}, Advisory{}, nil, ErrInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.current.Load()
	if s == nil {
		return Finding{}, Advisory{}, nil, ErrInput
	}
	for _, w := range s.rows {
		if w.id != id {
			continue
		}
		if w.revision != rev {
			return Finding{}, Advisory{}, nil, ErrConflict
		}
		f := m.finding(s, w, m.opts.Now())
		for _, src := range f.Sources {
			fc, yes := m.feeds[src.Feed]
			if !yes || !allowed(src.Feed) || (fc.Authority != AuthorityVendor && fc.Authority != AuthorityDistribution) {
				continue
			}
			k := src.Feed + "\x00" + src.Record
			i, ok := slices.BinarySearchFunc(m.advisories, k, func(a Advisory, k string) int { return strings.Compare(a.Feed+"\x00"+a.ID, k) })
			if !ok {
				continue
			}
			a := m.advisories[i]
			if a.Unlisted != nil {
				continue
			}
			check := func() bool {
				if m.current.Load() != s {
					return false
				}
				now := m.opts.Now()
				return m.status(w, now) == f.Status && m.finding(s, w, now).AdvisoryStale == f.AdvisoryStale
			}
			return f, a, check, nil
		}
		break
	}
	return Finding{}, Advisory{}, nil, ErrInput
}
