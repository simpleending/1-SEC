package exposure

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Optional fixture exporter is restricted to synthetic test data in a caller-owned directory.
func TestDashboardFixture(t *testing.T) {
	now := instant
	m, e := Open(fakeConfig("example"), t.TempDir(), Options{Now: func() time.Time { return now }})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	initial := m.Summary()
	if _, e = m.ImportAdvisories("vendor", snap(t, now)); e != nil {
		t.Fatal(e)
	}
	if _, e = m.ImportInventory(inv(t, "example", "1.0.0", now)); e != nil {
		t.Fatal(e)
	}
	summary := m.Summary()
	counts := m.FleetCounts()
	if counts.Fresh != summary.Coverage.Fresh || counts.NotReported != summary.Coverage.NotReported || counts.Affected != summary.Affected.Assets || counts.Open != summary.Open {
		t.Fatal("fleet counts diverged")
	}
	page, e := m.Findings(Query{})
	if e != nil || len(page.Items) != 1 || summary.Coverage.NotReported != 1 {
		t.Fatal(e, summary, page)
	}
	if out := os.Getenv("ONESEC_TEST_FIXTURE_DIR"); out != "" {
		for name, data := range map[string]any{"initial": initial, "observed": summary, "findings": page} {
			blob, e := json.Marshal(data)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(out, name+".json"), blob, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
}
func TestJoinedEvidenceCapacity(t *testing.T) {
	m, e := Open(fakeConfig("example"), t.TempDir(), Options{Now: func() time.Time { return instant }})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if _, e = m.ImportAdvisories("vendor", snap(t, instant)); e != nil {
		t.Fatal(e)
	}
	_, e = m.current.Load().matcher.matchBounded(Component{Name: "sample", Scope: "npm", Version: "1.0.0"}, 0)
	if e == nil {
		t.Fatal("must return error instead of emitting a truncated set")
	}
}
