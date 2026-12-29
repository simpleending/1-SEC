package main

// Decimal strings keep large unsigned counts exact in JSON readers. A null
// means the saved field was absent or invalid, including an omitted source.
type savedGapCount struct {
	Key       string  `json:"key"`
	Label     string  `json:"label"`
	Baseline  *uint64 `json:"baseline,string"`
	Candidate *uint64 `json:"candidate,string"`
	Reading   string  `json:"reading"`
}

func (c savedGapCount) Before() string { return evidenceMetric{Value: c.Baseline}.Text() }
func (c savedGapCount) After() string  { return evidenceMetric{Value: c.Candidate}.Text() }

// runtimeEvidence always emits the same ordered fields on both sides.
// Compare their magnitudes only. Files can come from different engines,
// restarts or reporting intervals. No subtraction or rate is meaningful.
func savedGapCounts(a, b moduleEvidenceReport) []savedGapCount {
	var out []savedGapCount
	add := func(left, right evidenceSource) {
		for i, m := range left.Metrics {
			if !m.isGapIndicator() {
				continue
			}
			x, y := m.Value, right.Metrics[i].Value
			reading := "Equal"
			switch {
			case x == nil || y == nil:
				reading = "Unknown"
			case *y > *x:
				reading = "Higher"
			case *y < *x:
				reading = "Lower"
			}
			out = append(out, savedGapCount{m.Key, m.Label, x, y, reading})
		}
	}
	add(a.Monitor, b.Monitor)
	add(a.Kernel, b.Kernel)
	return out
}
