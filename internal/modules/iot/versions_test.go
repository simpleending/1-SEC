package iot

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The forms are from advisories that CISA published in 2025 and 2026.
func TestVersionRanges(t *testing.T) {
	for _, c := range []struct {
		text, version string
		want          versionMatch
	}{
		{"vers:all/*", "V4.5", matchAll},
		{"vers:all/*", "FX_14.10", matchAll}, // all means all, also names nobody can compare
		{"vers:intdot/<4.7", "V4.5", matchRange},
		{"vers:intdot/<4.7", "4.10", matchNo}, // ten comes after seven
		{"vers:intdot/<4.7", "V4.7", matchNo},
		{"vers:intdot/<4.7", "4.7.0", matchNo},
		{"vers:intdot/<4.7", "4.7.1", matchNo},
		{"<V4.7", "4.6.9", matchRange},
		{"vers:all/<V4.4", "V4.3", matchRange},
		{"<=v6.79", "6.79", matchRange},
		{"<=v6.79", "6.80", matchNo},
		{"<=v6.79", "6.79.1", matchUnsure}, // is 6.79.1 part of 6.79?
		{"vers:intdot/<21.0.2.1", "21.0", matchUnsure},
		{"vers:intdot/<21.0.2.1", "20.0", matchRange},
		{">=6.309|<6.334", "6.310", matchRange},
		{">=6.309|<6.334", "6.334", matchNo},
		{">=6.309|<6.334", "6.308", matchNo},
		{"vers:generic/>=1.0|<2.0|>=3.0|<3.5", "2.5", matchNo},
		{"vers:generic/>=1.0|<2.0|>=3.0|<3.5", "3.4", matchRange},
		{"vers:generic/1.2|1.4", "1.4", matchExact},
		{"vers:generic/1.2|1.4", "1.3", matchNo},
		{"vers:generic/>=1.0|!=1.5|<2.0", "1.5", matchNo},
		{"vers:generic/>=1.0|!=1.5|<2.0", "1.6", matchRange},
		{"vers:generic/!=1.5", "1.6", matchRange},
		{"< V2025.1", "V2024.3", matchRange},
		{"<=2021", "2021", matchRange},
		{"<=10.97.2_CFR_3", "10.97", matchUnsure},
		{"<=FX_14.10.10", "14.9", matchUnsure},
		{"<4.7", "4.5 SP1", matchUnsure},
		{"<4.7", "", matchUnsure},
		{"<6.334|>=6.309", "9.9", matchUnsure}, // wrong order would say "every version"
		{"", "1.0", matchUnsure},
		{"<", "1.0", matchUnsure},
		{"=<4.7", "1.0", matchUnsure},
		{"before 4.7", "1.0", matchUnsure},
		{"<4.7%20", "1.0", matchUnsure},
		{"<4..7", "1.0", matchUnsure},
		{"<99999999999999999999999", "1.0", matchUnsure},
		{strings.Repeat("1|", 100) + "2", "1.0", matchUnsure},
	} {
		if got := inVersionRange(c.text, c.version); got != c.want {
			t.Errorf("%q against %q: %d, want %d", c.version, c.text, got, c.want)
		}
	}
}

func TestSameVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want versionMatch
	}{
		{"V4.5", "4.5", matchExact}, {"4.5", "4.5.0", matchExact}, {"2.1 SP1", "2.1 SP1", matchExact},
		{"4.5", "4.6", matchNo}, {"4.5.1", "4.5", matchUnsure}, {"1.0", "model_FD9187", matchUnsure},
	} {
		if got := sameVersion(c.a, c.b); got != c.want {
			t.Errorf("%q and %q: %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// ranges builds an advisory whose products differ only in their version text.
func ranges(names ...string) string {
	var leaves []string
	for i, name := range names {
		category := "product_version_range"
		if name, exact := strings.CutPrefix(name, "exact "); exact {
			category, names[i] = "product_version", name
		}
		leaves = append(leaves, fmt.Sprintf(`{"category":%q,"name":%q,"product":{"name":"x","product_id":"P%d"}}`, category, names[i], i))
	}
	return `{"branches":[{"category":"vendor","name":"Acme","branches":[{"category":"product_name","name":"PLC 9","branches":[` + strings.Join(leaves, ",") + `]}]}]}`
}

func TestAffectedAndFixedRanges(t *testing.T) {
	for name, c := range map[string]struct {
		products []string
		status   string
		want     string
	}{ // the device runs 1.0
		"before the fix":              {[]string{"<1.1"}, `"known_affected":["P0"]`, statusAffected},
		"all versions":                {[]string{"vers:all/*"}, `"known_affected":["P0"]`, statusAffected},
		"all, called one version":     {[]string{"exact vers:all/*"}, `"known_affected":["P0"]`, statusAffected},
		"after the fix":               {[]string{"<0.9"}, `"known_affected":["P0"]`, statusNotListed},
		"another single version":      {[]string{"exact 0.9"}, `"known_affected":["P0"]`, statusNotListed},
		"all affected, this fixed":    {[]string{"vers:all/*", "exact 1.0"}, `"known_affected":["P0"],"fixed":["P1"]`, statusFixed},
		"all affected, later fixed":   {[]string{"vers:all/*", "exact 1.1"}, `"known_affected":["P0"],"fixed":["P1"]`, statusAffected},
		"all affected, range fixed":   {[]string{"vers:all/*", ">=1.0"}, `"known_affected":["P0"],"fixed":["P1"]`, statusFixed},
		"two ranges disagree":         {[]string{"<2", ">=1.0"}, `"known_affected":["P0"],"fixed":["P1"]`, statusAffected},
		"unclear affected, fixed":     {[]string{"<2_CFR", ">=1.0"}, `"known_affected":["P0"],"fixed":["P1"]`, statusUnknown},
		"unclear affected, this one":  {[]string{"<2_CFR", "exact 1.0"}, `"known_affected":["P0"],"fixed":["P1"]`, statusFixed},
		"one range fits, one unclear": {[]string{"<0.9", "<2_CFR"}, `"known_affected":["P0","P1"]`, statusUnknown},
		"only a later fix is listed":  {[]string{">=1.1"}, `"fixed":["P0"]`, statusUnknown},
	} {
		if got := linkOne(t, ranges(c.products...), `[{"cve":"CVE-1","product_status":{`+c.status+`}}]`); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	// The product inside another one is a product of its own.
	tree := strings.TrimSuffix(ranges("<0.9"), "}") + `,"relationships":[{"category":"installed_on","product_reference":"P0","relates_to_product_reference":"X","full_product_name":{"name":"y","product_id":"R"}}]}`
	if got := linkOne(t, tree, `[{"cve":"CVE-1","product_status":{"known_affected":["P0","R"]}}]`); got != statusUnknown {
		t.Errorf("combined product: %s", got)
	}
}

func TestSimilarNameIsOnlyAHint(t *testing.T) {
	dir := t.TempDir()
	tree := strings.NewReplacer(`"Acme"`, `"Siemens"`, `"PLC 9"`, `"SIMATIC S7-1200 CPU 1211C AC/DC/Rly (6ES7211-1BE40-0XB0)"`).Replace(ranges("vers:all/*"))
	file := saveFile(t, dir, "a.json", advisory("A", "final", tree, `[{"cve":"CVE-1","product_status":{"known_affected":["P0"]}}]`))
	device := func(vendor, model string) *declaredDevice {
		return &declaredDevice{ID: vendor + model, Vendor: vendor, Model: model, Firmware: "V4.5"}
	}
	like := []*declaredDevice{device("Siemens AG", "6ES7211-1BE40-0XB0"), device("siemens", "SIMATIC S7-1200"), device("Siemens", "simatic s7-1200 cpu 1211c ac/dc/rly (6es7211-1be40-0xb0)")}
	other := []*declaredDevice{device("Siemens", "6ES7211-1AE40-0XB0"), device("Siemens", "SENTRON PAC"), device("Acme", "SIMATIC S7-1200"), device("Siemens", "PLC"), device("Siemens", "")}
	exact := device("Siemens", "SIMATIC S7-1200 CPU 1211C AC/DC/Rly (6ES7211-1BE40-0XB0)")
	if _, err := linkAdvisories(file, append(append(like, other...), exact)); err != nil {
		t.Fatal(err)
	}
	for _, d := range like {
		if d.links.state() != statusUnknown || len(d.links.similar) != 1 || !strings.Contains(d.links.similar[0], "1211C") {
			t.Errorf("%s: %s %q", d.ID, d.links.state(), d.links.similar)
		}
	}
	for _, d := range append(other, exact) {
		if len(d.links.similar) != 0 {
			t.Errorf("%s: %q", d.ID, d.links.similar)
		}
	}
	if exact.links.state() != statusAffected {
		t.Error("the exact name must still count")
	}
}

func TestNewAdvisoriesCountWithoutARestart(t *testing.T) {
	folder := t.TempDir()
	safe := advisory("A", "final", ranges("<0.9"), `[{"cve":"CVE-1","product_status":{"known_affected":["P0"]}}]`)
	saveFile(t, folder, "a.json", safe)
	s, cp, err := startConfigured(t, map[string]interface{}{"device_inventory": sampleInventory(t, t.TempDir()), "csaf_advisories": folder})
	if err != nil {
		t.Fatal(err)
	}
	count := func() int { return s.DeviceInventoryStatus().AdvisoryStates[statusAffected] }
	s.rereadAdvisories(folder)
	if count() != 0 || len(cp.ofType("device_advisory_match")) != 0 {
		t.Fatal("nothing is affected yet")
	}
	saveFile(t, folder, "b.json", advisory("B", "final", ranges("vers:all/*"), `[{"cve":"CVE-2","product_status":{"known_affected":["P0"]}}]`))
	s.rereadAdvisories(folder)
	now := count()
	if now == 0 || len(cp.ofType("device_advisory_match")) != 1 {
		t.Fatalf("%d affected, alerts %v", now, cp.alertTitles())
	}
	saveFile(t, folder, "c.json", strings.Replace(safe, `"id":"A"`, `"id":"C"`, 1))
	s.rereadAdvisories(folder)
	if count() != now || len(cp.ofType("device_advisory_match")) != 1 {
		t.Fatal("known devices must not be reported again")
	}
	// A folder that goes away must not turn affected devices into unknown ones.
	if err := os.Rename(folder, filepath.Join(t.TempDir(), "gone")); err != nil {
		t.Skip(err)
	}
	s.rereadAdvisories(folder)
	if st := s.DeviceInventoryStatus(); st.AdvisoryStates[statusAffected] != now || st.AdvisoryProblem == "" || time.Since(st.AdvisoriesRead) > time.Minute {
		t.Fatalf("%+v", st)
	}
}

// The first and the last affected version are the ends of a range that the
// advisory does not spell out. The device has version 1.0.
func TestFirstAndLastAffected(t *testing.T) {
	for _, c := range [][3]string{
		{"exact 0.9", "first_affected", statusUnknown}, {"exact 1.1", "last_affected", statusUnknown},
		{"exact 1.0", "first_affected", statusAffected}, {"exact 1.0", "last_affected", statusAffected},
		{"exact 0.9", "known_affected", statusNotListed},
	} {
		if got := linkOne(t, ranges(c[0]), `[{"cve":"CVE-1","product_status":{"`+c[1]+`":["P0"]}}]`); got != c[2] {
			t.Errorf("%v: %s", c, got)
		}
	}
}
