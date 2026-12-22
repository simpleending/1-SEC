package exposure

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"testing"
	"time"
)

func TestVendorNoFixAndExplicitMitigation(t *testing.T) {
	for _, v := range []struct{ status, just, mit, expected, fix string }{
		{"no_fix_available", "", "", StatusNoFix, FixNone},
		{"will_not_fix", "", "Turn off the optional feature per this fixture's advisory.", StatusNoFix, FixMitigation},
		{"not_affected", "Vendor confirms this exact version includes its backport.", "", StatusNotAffected, ""},
	} {
		t.Run(v.status, func(t *testing.T) {
			m, err := Open(fakeConfig("one"), t.TempDir(), Options{Now: func() time.Time { return instant }})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			var doc map[string]any
			if err = json.Unmarshal(snap(t, instant), &doc); err != nil {
				t.Fatal(err)
			}
			doc["statements"] = []any{map[string]any{"id": "TEST-PACKAGE-1", "package": "sample", "ecosystem": "npm", "versions": []string{"1.0.0"}, "status": v.status, "justification": v.just, "mitigation": v.mit, "modified": instant}}
			if _, err = m.ImportAdvisories("vendor", fixture(t, doc)); err != nil {
				t.Fatal(err)
			}
			if _, err = m.ImportInventory(inv(t, "one", "1.0.0", instant)); err != nil {
				t.Fatal(err)
			}
			rows, err := m.Findings(Query{})
			if err != nil || len(rows.Items) != 1 {
				t.Fatalf("rows: %+v, error: %v", rows, err)
			}
			row := rows.Items[0]
			if row.Status != v.expected || v.fix != "" && row.FixState != v.fix || row.FixedVersion != "" {
				t.Fatalf("incorrect applicability: %+v", row)
			}
		})
	}
}

func TestSignedSensorStillRequiresEnrolledDeviceBinding(t *testing.T) {
	cfg := fakeConfig("one")
	cfg.Assets[1].SensorID = "enrolled-sensor"
	m, err := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return instant }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	doc := map[string]any{"device_id": "quiet", "vendor": "Fixture", "model": "Q", "firmware_version": "2.0", "observed_at": instant.Format(time.RFC3339)}
	m.ObserveFirmware("other-sensor", doc)
	if len(m.firmware) != 0 {
		t.Fatal("wrong sensor admitted")
	}
	m.ObserveFirmware("enrolled-sensor", doc)
	select {
	case r := <-m.firmware:
		m.acceptFirmware(r)
	default:
		t.Fatal("enrolled report missing")
	}
	if m.Summary().Coverage.Fresh != 1 {
		t.Fatal("accepted and validated report not counted")
	}
}

func TestOfflineCatalogRetainsDataAndSchedulesRetry(t *testing.T) {
	now := instant
	cfg := fakeConfig("one")
	cfg.Feeds[0].Path = t.TempDir() + "/missing-supplied-file.json"
	m, e := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return now }})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if _, e = m.ImportAdvisories("vendor", snap(t, now)); e != nil {
		t.Fatal(e)
	}
	if _, e = m.ImportInventory(inv(t, "one", "1.0.0", now)); e != nil {
		t.Fatal(e)
	}
	_ = m.refresh(nil)
	sum := m.Summary()
	f := sum.Feeds[0]
	if f.Failures != 1 || f.NextAttempt == nil || sum.Affected.Assets != 1 {
		t.Fatalf("lost cached findings or retry: %+v", sum)
	}
	now = now.Add(10 * 24 * time.Hour)
	_ = m.refresh(nil)
	sum = m.Summary()
	if sum.Coverage.Stale != 1 || sum.Feeds[0].Failures != 2 {
		t.Fatalf("expired cache not visibly stale: %+v", sum)
	}
}

// This opt-in characterization measures the supplied-evidence parser, not a service SLO.
func TestMeasureSuppliedParserPercentiles(t *testing.T) {
	if os.Getenv("ONESEC_TEST_MEASURE") != "1" {
		t.Skip("opt-in synthetic performance profile")
	}
	const runs = 20
	for _, n := range []int{1000, 10000} {
		p := map[string]map[string]string{}
		for i := 0; i < n; i++ {
			p[fmt.Sprintf("node_modules/p%d", i)] = map[string]string{"version": "1.2.3"}
		}
		raw := fixture(t, map[string]any{"lockfileVersion": 3, "packages": p})
		times := make([]time.Duration, 0, runs)
		allocs := make([]uint64, 0, runs)
		for i := 0; i < runs+1; i++ {
			runtime.GC()
			var a, b runtime.MemStats
			runtime.ReadMemStats(&a)
			start := time.Now()
			out, err := parseInventory(Import{Asset: "node", Format: FormatNPM, Document: raw}, AssetConfig{ID: "node", Kind: "host"})
			elapsed := time.Since(start)
			runtime.ReadMemStats(&b)
			if err != nil || len(out.components) != n {
				t.Fatal(err)
			}
			if i != 0 {
				times = append(times, elapsed)
				allocs = append(allocs, b.TotalAlloc-a.TotalAlloc)
			}
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		sort.Slice(allocs, func(i, j int) bool { return allocs[i] < allocs[j] })
		t.Logf("passive npm parser n=%d runs=%d warmup=1 nearest-rank p50=%v p95=%v total_alloc_p95_bytes=%d", n, runs, times[9], times[18], allocs[18])
	}
}
