package exposure

// FleetCounts deliberately contains no asset, package, finding or account identifiers.
// Counts derive from one immutable snapshot rather than constructing the local dashboard.
type FleetCounts struct{ Enrolled, Fresh, Partial, Stale, NotReported, Affected, Open int }

func (m *Manager) FleetCounts() FleetCounts {
	s := m.current.Load()
	now := m.opts.Now().UTC()
	out := FleetCounts{Enrolled: len(m.assets)}
	states := make(map[string]int, min(out.Enrolled, len(s.reports)))
	affected := map[string]struct{}{}
	for _, r := range s.reports {
		n := 1
		if !r.Complete {
			n = 2
		}
		if m.reportStale(r, now) {
			n = 3
		}
		if n > states[r.Asset] {
			states[r.Asset] = n
		}
	}
	for _, n := range states {
		switch n {
		case 1:
			out.Fresh++
		case 2:
			out.Partial++
		case 3:
			out.Stale++
		}
	}
	out.NotReported = out.Enrolled - out.Fresh - out.Partial - out.Stale
	for _, w := range s.rows {
		status := m.status(w, now)
		if confirmed(status) {
			affected[w.asset.ID] = struct{}{}
		}
		if open(status) {
			if _, active, _, _ := activeDecision(s, w, now); !active {
				out.Open++
			}
		}
	}
	out.Affected = len(affected)
	return out
}
