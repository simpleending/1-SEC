package datapoisoning

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// Receipt labels here are imaginary. This exercises bookkeeping on already
// supplied metadata without loading or verifying any files.
func TestDatasetBookkeeping(t *testing.T) {
	labels := []revisionReceipt{
		{},
		{digest: "red", parent: "", source: "press", version: 1},
		{digest: "green", parent: "red", source: "press", version: 2},
		{digest: "blue", parent: "green", source: "press", version: 3},
		{digest: "yellow", parent: "red", source: "studio", version: 2},
		{digest: "brown", parent: "red", source: "press", version: 5},
		{digest: "rose", parent: "green", source: "press", version: 2},
		{digest: "lilac", parent: "red", source: "press", version: 2},
	}
	g := NewDataIntegrityTracker()
	// Interleave unrelated series to exercise isolation and every four-entry
	// sequence, including empty receipts between otherwise matching updates.
	const n = 4096
	for step := 0; step < 4; step++ {
		for seq := 0; seq < n; seq++ {
			key := fmt.Sprintf("sample-%d", seq)
			digit := func(pos int) int { return (seq >> (3 * pos)) & 7 }
			now := labels[digit(step)]
			hash := now.digest
			var prior revisionReceipt
			var last string
			if step > 0 {
				prior = labels[digit(step-1)]
			}
			for p := step - 1; p >= 0; p-- {
				if h := labels[digit(p)].digest; h != "" {
					last = h
					break
				}
			}
			expected := DataUpdateResult{TooEarlyToTell: true, PreviousHash: last,
				IntegrityViolation: hash != "" && last != "" && hash != last,
				signedSuccessor:    now.source == "press" && (((digit(step) == 2 || digit(step) == 7) && prior.digest == "red") || (digit(step) == 3 && prior.digest == "green")),
			}
			observed := g.recordUpdate(key, "press", hash, 10, 0, now, nil, core.InputMissing)
			if observed != expected {
				t.Fatalf("sequence %d, step %d: got %+v, want %+v", seq, step, observed, expected)
			}
		}
	}
	t.Log("4096 independent histories, 16384 updates")
}

func BenchmarkDatasetBookkeeping(b *testing.B) {
	const n = 1024
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("series-%d", i)
	}
	for _, label := range []string{"Bare", "Present", "Mixed", "Alternating"} {
		for _, start := range []bool{true, false} {
			name := "Repeat"
			if start {
				name = "New"
			}
			b.Run(label+"/"+name, func(b *testing.B) {
				var values [n]revisionReceipt
				for j := range n {
					if label == "Alternating" || label == "Present" || label == "Mixed" && j%16 == 0 {
						values[j] = revisionReceipt{digest: "edition", source: "press", version: 1}
					}
				}
				g := NewDataIntegrityTracker()
				var empty [n]revisionReceipt
				use := &values
				fill := func() {
					for j, id := range ids {
						g.recordUpdate(id, "press", "edition", 10, 0, use[j], nil, core.InputMissing)
					}
					if label == "Alternating" {
						if use == &values {
							use = &empty
						} else {
							use = &values
						}
					}
				}
				if !start {
					fill()
				}
				b.ReportAllocs()
				for b.Loop() {
					if start {
						g = NewDataIntegrityTracker()
					}
					fill()
				}
				if len(g.datasets) != n {
					b.Fatalf("unexpected count %d", len(g.datasets))
				}
			})
		}
	}
}
