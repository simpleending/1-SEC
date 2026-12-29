package core

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

// One address can report two events, and one event can appear at more
// than one address. The first pair need not belong to a complete group.
func TestDistributedIndependentPairsInEveryOrder(t *testing.T) {
	rows := []struct{ address, parent int }{{1, 1}, {1, 2}, {2, 1}, {3, 3}}
	var order []int
	tried, missed := 0, 0
	var visit func()
	visit = func() {
		if len(order) < len(rows) {
			for i := range rows {
				if !slices.Contains(order, i) {
					order = append(order, i)
					visit()
					order = order[:len(order)-1]
				}
			}
			return
		}
		tried++
		var reports []*Alert
		var want []string
		for _, i := range order {
			r := rows[i]
			a := distributedExample(fmt.Sprintf("192.0.2.%d", r.address), "example")
			a.Metadata["parent_event_id"] = fmt.Sprintf("entry-%d", r.parent)
			reports = append(reports, a)
			if i != 0 {
				want = append(want, a.ID)
			}
		}
		got := correlated(t, reports...)
		if len(got) == 0 {
			missed++
			return
		}
		if len(got) != 1 || got[0].Type != "distributed_finding" || !got[0].ObservationOnly || got[0].Metadata["source_count"] != 3 {
			t.Fatalf("wrong advisory for order %v", order)
		}
		ids, _ := got[0].Metadata["related_alert_ids"].([]string)
		if !slices.Equal(ids, want) {
			t.Fatalf("wrong supporting references for order %v", order)
		}
	}
	visit()
	if tried != 24 || missed != 0 {
		t.Fatalf("missed %d of %d input orders", missed, tried)
	}
}

func TestDistributedDistinctTotalsAreInsufficient(t *testing.T) {
	// Three addresses and three events, but only two independent pairs.
	rows := [][2]int{{1, 1}, {1, 2}, {1, 3}, {2, 1}, {3, 1}}
	var reports []*Alert
	for _, r := range rows {
		a := distributedExample(fmt.Sprintf("192.0.2.%d", r[0]), "example")
		a.Metadata["parent_event_id"] = fmt.Sprintf("entry-%d", r[1])
		reports = append(reports, a)
	}
	if got := correlated(t, reports...); len(got) != 0 {
		t.Fatal("independent address and parent totals do not prove a group")
	}
}

// Check all 512 subsets of a 3 by 3 grid against a separate brute force
// count. Distinct totals alone do not tell us how the pairs fit together.
func TestDistributedSmallWindows(t *testing.T) {
	var grid [9]distributedPair
	for i := range grid {
		grid[i] = distributedPair{
			address: netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + i/3)}),
			parent:  fmt.Sprint(i % 3),
			alertID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1),
		}
	}
	for mask := 0; mask < 1<<len(grid); mask++ {
		var rows []distributedPair
		for i, r := range grid {
			if mask&(1<<i) != 0 {
				rows = append(rows, r)
			}
		}
		best := 0
		for subset := mask; subset != 0; subset = (subset - 1) & mask {
			var addresses, parents, count int
			for i := range grid {
				if subset&(1<<i) == 0 {
					continue
				}
				address, parent := 1<<(i/3), 1<<(i%3)
				if addresses&address != 0 || parents&parent != 0 {
					count = 0
					break
				}
				addresses |= address
				parents |= parent
				count++
			}
			best = max(count, best)
		}
		for range 2 {
			got, ids := independentFindings(rows)
			if got != best {
				t.Fatalf("grid %09b got %d, want %d", mask, got, best)
			}
			if got >= 3 {
				var addresses, parents int
				for _, id := range ids {
					i := slices.IndexFunc(grid[:], func(r distributedPair) bool { return r.alertID == id })
					if i < 0 || mask&(1<<i) == 0 || addresses&(1<<(i/3)) != 0 || parents&(1<<(i%3)) != 0 {
						t.Fatalf("grid %09b has invalid references %v", mask, ids)
					}
					addresses |= 1 << (i / 3)
					parents |= 1 << (i % 3)
				}
				if len(ids) != got {
					t.Fatalf("grid %09b missing references", mask)
				}
			}
			slices.Reverse(rows)
		}
	}
}

func TestDistributedFullWindow(t *testing.T) {
	var rows []distributedPair
	add := func(address, parent int) {
		rows = append(rows, distributedPair{
			address: netip.AddrFrom4([4]byte{192, 0, 2, byte(address)}),
			parent:  fmt.Sprint(parent),
			alertID: fmt.Sprintf("00000000-0000-4000-8000-%012d", len(rows)+1),
		})
	}
	// Fitting the last address requires moving all 15 earlier choices.
	for i := 1; i <= 15; i++ {
		add(i, i)
		add(i, i+1)
	}
	add(1, 1)
	add(16, 1)
	if len(rows) != len(sourceAlertWindow{}.receipts) {
		t.Fatal("fixture no longer fills one window")
	}
	var want []string
	for i := 1; i < len(rows); i += 2 {
		want = append(want, rows[i].alertID)
	}
	count, ids := independentFindings(rows)
	if count != 16 || !slices.Equal(ids, want) {
		t.Fatalf("wrong references after reassignment: %d %v", count, ids)
	}
	rows[1].alertID = "unavailable"
	count, ids = independentFindings(rows)
	if count != 16 || !slices.Equal(ids, want[1:]) {
		t.Fatal("unavailable reference changed the count or leaked into the result")
	}
}
