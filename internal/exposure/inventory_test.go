package exposure

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var instant = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func fakeConfig(tenant string) Config {
	return Config{Enabled: true, Tenant: tenant, Assets: []AssetConfig{{ID: "node", Kind: "host"}, {ID: "quiet", Kind: "device"}}, Feeds: []FeedConfig{{Name: "vendor", Authority: AuthorityVendor, Ecosystems: []string{"npm"}}}}
}
func fixture(t testing.TB, x any) []byte {
	t.Helper()
	b, e := json.Marshal(x)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func snap(t testing.TB, at time.Time) []byte {
	return fixture(t, map[string]any{"format": SnapshotFormat, "feed": "vendor", "complete": true, "generated_at": at, "advisories": []any{map[string]any{"id": "TEST-PACKAGE-1", "modified": at, "published": at, "summary": "Synthetic test advisory", "affected": []any{map[string]any{"package": map[string]string{"name": "sample", "ecosystem": "npm"}, "ranges": []any{map[string]any{"type": "SEMVER", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "2.0.0"}}}}}}}}})
}
func inv(t testing.TB, tenant, version string, at time.Time) Import {
	return Import{Tenant: tenant, Asset: "node", Format: FormatNPM, ObservedAt: at, Complete: true, Document: fixture(t, map[string]any{"lockfileVersion": 3, "packages": map[string]any{"node_modules/sample": map[string]string{"version": version}}})}
}
func TestInventoryThroughSnapshots(t *testing.T) {
	dir := t.TempDir()
	cfg := fakeConfig("one")
	now := instant
	m, err := Open(cfg, dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	if m.Summary().Coverage.NotReported != 2 {
		t.Fatal("missing enrollment coverage")
	}
	if _, err := m.ImportInventory(inv(t, "two", "1.0.0", now)); !errors.Is(err, ErrInput) {
		t.Fatalf("foreign tenant: %v", err)
	}
	doc := inv(t, "one", "1.0.0", now)
	other := doc
	other.Asset = "unenrolled"
	if _, err := m.ImportInventory(other); !errors.Is(err, ErrInput) {
		t.Fatalf("unenrolled: %v", err)
	}
	if _, err = m.ImportAdvisories("vendor", snap(t, now)); err != nil {
		t.Fatal(err)
	}
	if _, err = m.ImportInventory(doc); err != nil {
		t.Fatal(err)
	}
	if r, e := m.ImportInventory(doc); e != nil || r.Status != "unchanged" {
		t.Fatalf("repeat: %+v %v", r, e)
	}
	p, e := m.Findings(Query{Asset: "node"})
	if e != nil || len(p.Items) != 1 || p.Items[0].Status != StatusAffected || p.Items[0].FixedVersion != "2.0.0" {
		t.Fatalf("initial %+v %v", p, e)
	}
	f := p.Items[0]
	if e = m.Decide(DecisionRequest{ID: f.ID, Revision: f.Revision, Reason: "Owner reviewing", State: "snoozed", ExpiresAt: now.Add(time.Hour)}, "test operator"); e != nil {
		t.Fatal(e)
	}
	if _, err = m.ImportInventory(inv(t, "one", "2.0.0", now)); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting same observation: %v", err)
	}
	now = now.Add(time.Hour * 2)
	if _, err = m.ImportInventory(inv(t, "one", "2.0.0", now)); err != nil {
		t.Fatal(err)
	}
	p, _ = m.Findings(Query{})
	if len(p.Items) != 1 || p.Items[0].Status != StatusRemediated {
		t.Fatalf("remediation %+v", p)
	}
	m.Close()
	m, err = Open(cfg, dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	p, _ = m.Findings(Query{})
	if len(p.Items) != 1 || p.Items[0].Status != StatusRemediated {
		t.Fatal("lost remediation")
	}
	if other, e := Open(fakeConfig("two"), dir, Options{}); e == nil {
		other.Close()
		t.Fatal("foreign persisted tenant admitted")
	}
	now = now.Add(10 * 24 * time.Hour)
	if m.Summary().Coverage.Stale != 1 {
		t.Fatal("stale observation not counted")
	}
}
func TestLimitNotFix(t *testing.T) {
	for _, k := range []struct {
		v    string
		want bool
	}{{"1.5.0", true}, {"2.0.0", false}, {"3.0.0", false}} {
		a, f, e := evaluateRanges([][]rangeEvent{{{"introduced", "0"}, {"limit", "2.0.0"}}}, k.v, compareSemver)
		if e != nil || a != k.want || f != "" {
			t.Fatalf("%s affected=%t fixed=%s %v", k.v, a, f, e)
		}
	}
}
func TestFutureLockNotAccepted(t *testing.T) {
	in := inv(t, "one", "1.0.0", instant)
	in.Document = []byte(strings.Replace(string(in.Document), "\"lockfileVersion\":3", "\"lockfileVersion\":9", 1))
	if _, e := parseInventory(in, AssetConfig{ID: "node", Kind: "host"}); e == nil {
		t.Fatal("unrecognized npm lockfile")
	}
}
func TestSnapshotConcurrentReaders(t *testing.T) {
	m, e := Open(fakeConfig("one"), t.TempDir(), Options{Now: func() time.Time { return instant }})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	var wg sync.WaitGroup
	wg.Add(4)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				m.Summary()
				m.Findings(Query{})
			}
		}()
	}
	go func() {
		defer wg.Done()
		if _, e := m.ImportInventory(inv(t, "one", "1.0.0", instant)); e != nil {
			t.Error(e)
		}
	}()
	go func() {
		defer wg.Done()
		if _, e := m.ImportAdvisories("vendor", snap(t, instant)); e != nil {
			t.Error(e)
		}
	}()
	wg.Wait()
	if m.Summary().Affected.Assets != 1 {
		t.Fatal("lost concurrent update")
	}
}
func BenchmarkSuppliedInventory(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			p := map[string]map[string]string{}
			for i := 0; i < n; i++ {
				p[fmt.Sprintf("node_modules/p%d", i)] = map[string]string{"version": "1.2.3"}
			}
			raw := fixture(b, map[string]any{"lockfileVersion": 3, "packages": p})
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				v, e := parseInventory(Import{Asset: "node", Format: FormatNPM, Document: raw}, AssetConfig{ID: "node", Kind: "host"})
				if e != nil || len(v.components) != n {
					b.Fatalf("ingest count %v", e)
				}
			}
		})
	}
}
