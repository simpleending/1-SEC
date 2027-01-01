package core

import "sort"

// OpenAlerts counts the alerts that nobody handled yet, by severity. Those that
// an exception keeps quiet are counted with the exceptions.
func (p *AlertPipeline) OpenAlerts() map[string]int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	open := map[string]int{SeverityCritical.String(): 0, SeverityHigh.String(): 0}
	for _, a := range p.alerts {
		if a.Status == AlertStatusOpen && a.ExceptedBy == "" {
			open[a.Severity.String()]++
		}
	}
	return open
}

type alertKind struct {
	newest *Alert
	count  int
}

// newestKinds lists each kind of alert once, the newest first, so that a flood
// of one kind does not hide the others.
func (p *AlertPipeline) newestKinds(limit int) []alertKind {
	p.mu.RLock()
	defer p.mu.RUnlock()
	type key struct {
		module, name, title string
		severity            Severity
		status              AlertStatus
	}
	var kinds []alertKind
	at := map[key]int{}
	for i := len(p.alerts) - 1; i >= 0; i-- {
		a := p.alerts[i]
		k := key{a.Module, a.Type, a.Title, a.Severity, a.Status}
		n, known := at[k]
		if !known {
			n = len(kinds)
			at[k] = n
			kinds = append(kinds, alertKind{newest: a})
		}
		kinds[n].count++
	}
	return kinds[:min(limit, len(kinds))]
}

// makeRoom drops alerts from a full list, but takes them from whatever fills
// it. Otherwise somebody could send thousands of harmless attacks to push the
// one alert out that matters. The order of the rest stays.
func makeRoom(alerts []*Alert, drop int) []*Alert {
	return dropFairly(alerts, drop, func(a *Alert) (string, string) {
		source, _ := a.Metadata["source_ip"].(string)
		return a.Module + "\x00" + a.Type + "\x00" + a.Severity.String(), source
	})
}

func dropFairly[T any](alerts []T, drop int, about func(T) (kind, source string)) []T {
	kinds, from := map[string][]int{}, make([]string, len(alerts))
	for i, a := range alerts {
		kind, source := about(a)
		kinds[kind], from[i] = append(kinds[kind], i), source
	}
	gone := make([]bool, len(alerts))
	for kind, n := range fairShares(kinds, drop) {
		// Within a kind, the address with the most alerts gives first.
		sources := map[string][]int{}
		for _, i := range kinds[kind] {
			sources[from[i]] = append(sources[from[i]], i)
		}
		for source, n := range fairShares(sources, n) {
			for _, i := range sources[source][:n] { // the oldest ones
				gone[i] = true
			}
		}
	}
	kept := alerts[:0]
	for i, a := range alerts {
		if !gone[i] {
			kept = append(kept, a)
		}
	}
	clear(alerts[len(kept):])
	return kept
}

// fairShares says how many entries each group gives up, drop in all. The
// largest groups shrink first, until they are as small as the next ones. Every
// group holds positions in rising order. Where groups are equal, the one with
// the oldest entry gives first.
func fairShares(groups map[string][]int, drop int) map[string]int {
	names := make([]string, 0, len(groups))
	largest := 0
	for name, group := range groups {
		names = append(names, name)
		largest = max(largest, len(group))
	}
	above := func(size int) (n int) {
		for _, group := range groups {
			n += max(0, len(group)-size)
		}
		return n
	}
	// The largest size that frees enough.
	size := sort.Search(largest, func(less int) bool { return above(largest-less) >= drop })
	size = largest - size
	shares := make(map[string]int, len(groups))
	left := drop
	for name, group := range groups {
		if n := len(group) - size - 1; n > 0 {
			shares[name] = n
			left -= n
		}
	}
	// One more from as many of the groups that are still too large as needed.
	sort.Slice(names, func(i, j int) bool { return groups[names[i]][shares[names[i]]] < groups[names[j]][shares[names[j]]] })
	for _, name := range names {
		if left > 0 && len(groups[name])-shares[name] > size {
			shares[name]++
			left--
		}
	}
	return shares
}
