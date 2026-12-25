package exposure

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func vexFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.vex.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func openVEX(product, status, extra string) string {
	return `{"@context":"https://openvex.dev/ns/v0.2.0","author":"Sample Vendor","timestamp":"2026-01-01T00:00:00Z",
	"statements":[{"vulnerability":{"name":"TEST-PACKAGE-1"},"products":[{"@id":"` + product + `"}],"status":"` + status + `"` + extra + `}]}`
}

const why = `,"justification":"vulnerable_code_not_present"`

// vexFinding runs one vulnerable package through a manager configured with docs.
func vexFinding(t *testing.T, assets []string, docs ...string) (*Manager, Finding) {
	t.Helper()
	cfg := fakeConfig("one")
	for _, doc := range docs {
		cfg.VEX = append(cfg.VEX, VEXConfig{Path: vexFile(t, doc), Assets: assets})
	}
	m, err := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return instant }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err = m.ImportAdvisories("vendor", snap(t, instant)); err != nil {
		t.Fatal(err)
	}
	if _, err = m.ImportInventory(inv(t, "one", "1.0.0", instant)); err != nil {
		t.Fatal(err)
	}
	page, err := m.Findings(Query{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("findings: %+v %v", page.Items, err)
	}
	return m, page.Items[0]
}

func TestVEXChangesStatusAndStaysVisible(t *testing.T) {
	m, f := vexFinding(t, []string{"node"}, openVEX("pkg:npm/sample@1.0.0", "not_affected", why))
	if f.Status != StatusNotAffected || f.VEX == nil || f.VEX.Author != "Sample Vendor" || f.VEX.Document != "app.vex.json" {
		t.Fatalf("finding = %s %+v", f.Status, f.VEX)
	}
	if !strings.Contains(strings.Join(f.Reasons, " "), "vulnerable_code_not_present") {
		t.Fatalf("reasons = %v", f.Reasons)
	}
	summary := m.Summary()
	if summary.Open != 0 || summary.Status[StatusNotAffected] != 1 || len(summary.VEX) != 1 || summary.VEX[0].Statements != 1 {
		t.Fatalf("summary = %+v %+v", summary.Status, summary.VEX)
	}
}

func TestVEXStatusMapping(t *testing.T) {
	product := "pkg:npm/sample@1.0.0"
	cyclone := func(ref, state, versions string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"lib","purl":"pkg:npm/sample@1.0.0"}],
		"vulnerabilities":[{"id":"TEST-PACKAGE-1","analysis":{"state":"` + state + `","justification":"code_not_reachable"},"affects":[{"ref":"` + ref + `"` + versions + `}]}]}`
	}
	for name, tc := range map[string]struct {
		doc, want string
		applied   bool
	}{
		"fixed":               {openVEX(product, "fixed", ""), StatusRemediated, true},
		"affected":            {openVEX(product, "affected", ""), "", true},
		"investigating":       {openVEX(product, "under_investigation", ""), "", true},
		"any version":         {openVEX("pkg:npm/sample", "not_affected", why), StatusNotAffected, true},
		"subcomponent":        {strings.Replace(openVEX("pkg:oci/app", "not_affected", why), `"pkg:oci/app"`, `"pkg:oci/app","subcomponents":[{"@id":"pkg:npm/sample@1.0.0"}]`, 1), StatusNotAffected, true},
		"no reason":           {openVEX(product, "not_affected", ""), "", false},
		"fixed no version":    {openVEX("pkg:npm/sample", "fixed", ""), "", false},
		"other version":       {openVEX("pkg:npm/sample@9.9.9", "not_affected", why), "", false},
		"other package":       {openVEX("pkg:npm/other@1.0.0", "not_affected", why), "", false},
		"other ecosystem":     {openVEX("pkg:pypi/sample@1.0.0", "not_affected", why), "", false},
		"other vulnerability": {strings.Replace(openVEX(product, "not_affected", why), "TEST-PACKAGE-1", "CVE-2000-1", 1), "", false},
		"cyclonedx bom-ref":   {cyclone("lib", "not_affected", ""), StatusNotAffected, true},
		"cyclonedx bom-link":  {cyclone("urn:cdx:abc/1#lib", "false_positive", ""), StatusNotAffected, true},
		"cyclonedx resolved":  {cyclone(product, "resolved", ""), StatusRemediated, true},
		"cyclonedx version":   {cyclone("pkg:npm/sample", "not_affected", `,"versions":[{"version":"2.0.0","status":"unaffected"}]`), "", false},
		"cyclonedx range":     {cyclone("pkg:npm/sample", "not_affected", `,"versions":[{"range":"vers:npm/>=1.0.0"}]`), "", false},
	} {
		t.Run(name, func(t *testing.T) {
			_, base := vexFinding(t, []string{"node"})
			_, f := vexFinding(t, []string{"node"}, tc.doc)
			want := tc.want
			if want == "" {
				want = base.Status
			}
			if f.Status != want || (f.VEX != nil) != tc.applied {
				t.Fatalf("status = %s want %s, vex = %+v", f.Status, want, f.VEX)
			}
		})
	}
}

func TestVEXOnlyAppliesToListedAssets(t *testing.T) {
	cfg := fakeConfig("one")
	other := ""
	for _, a := range cfg.Assets {
		if a.ID != "node" {
			other = a.ID
		}
	}
	_, f := vexFinding(t, []string{other}, openVEX("pkg:npm/sample@1.0.0", "not_affected", why))
	if f.Status == StatusNotAffected || f.VEX != nil {
		t.Fatalf("a statement for another asset was applied: %+v", f)
	}
}

func TestVEXNewestStatementWins(t *testing.T) {
	older := openVEX("pkg:npm/sample@1.0.0", "not_affected", why)
	newer := strings.Replace(openVEX("pkg:npm/sample@1.0.0", "affected", ""), "2026-01-01", "2026-02-01", 1)
	same := openVEX("pkg:npm/sample@1.0.0", "affected", "")
	for name, docs := range map[string][]string{"newer retracts": {older, newer}, "reverse order": {newer, older}, "tie is cautious": {older, same}} {
		t.Run(name, func(t *testing.T) {
			_, f := vexFinding(t, []string{"node"}, docs...)
			if f.Status == StatusNotAffected || f.VEX == nil || f.VEX.Status != vexAffected {
				t.Fatalf("finding = %s %+v", f.Status, f.VEX)
			}
		})
	}
}

func TestVEXBadConfigurationFailsOpen(t *testing.T) {
	good := vexFile(t, openVEX("pkg:npm/sample@1.0.0", "not_affected", why))
	for name, doc := range map[string]VEXConfig{
		"relative path": {Path: "a.json", Assets: []string{"node"}},
		"no assets":     {Path: good},
		"unknown asset": {Path: good, Assets: []string{"ghost"}},
		"missing file":  {Path: filepath.Join(t.TempDir(), "none.json"), Assets: []string{"node"}},
		"not json":      {Path: vexFile(t, "{"), Assets: []string{"node"}},
		"not vex":       {Path: vexFile(t, `{"name":"x"}`), Assets: []string{"node"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := fakeConfig("one")
			cfg.VEX = []VEXConfig{doc}
			m, err := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return instant }})
			if err == nil {
				_ = m.Close()
				t.Fatal("opened with a vex configuration it cannot honour")
			}
		})
	}
}
