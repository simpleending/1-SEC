package exposure

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSuppliedEvidenceFormats(t *testing.T) {
	for _, c := range []struct {
		format, kind, os, release string
		doc                       any
		expect                    int
	}{
		{FormatComposer, "application", "", "", map[string]any{"packages": []map[string]string{{"name": "example/package", "version": "1.2.0"}}}, 1},
		{FormatDpkg, "host", "debian", "12", "Package: sample\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1+deb12u2\n\n", 1},
		{FormatPip, "application", "", "", "widget==1.2.3\n", 1},
		{FormatCargo, "application", "", "", "[[package]]\nname = \"widget\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n", 1},
		{FormatCycloneDX, "application", "", "", map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []map[string]string{{"type": "library", "name": "sample", "version": "1.0", "purl": "pkg:npm/sample@1.0"}}}, 1},
		{FormatComponents, "host", "", "", map[string]any{"components": []map[string]string{{"type": "windows", "name": "widget", "vendor": "Sample", "version": "2.0"}}}, 1},
		{FormatFirmware, "device", "", "", map[string]string{"device_id": "node", "vendor": "TestVendor", "model": "FixtureUnit", "firmware_version": "2.0", "observed_at": instant.Format(time.RFC3339)}, 1},
	} {
		t.Run(c.format, func(t *testing.T) {
			v, e := parseInventory(Import{Asset: "node", Format: c.format, OS: c.os, OSVersion: c.release, Document: fixture(t, c.doc)}, AssetConfig{ID: "node", Kind: c.kind})
			if e != nil || len(v.components) != c.expect {
				t.Fatalf("%s %#v %v", c.format, v, e)
			}
		})
	}
}
func TestNamespaceAndDistroVersion(t *testing.T) {
	if advisoryScope("Ubuntu:22.04:Pro") != "" || advisoryScope("Red Hat:enterprise_linux:9:unreported_stream") != "" {
		t.Fatal("unsupported support tier collapsed into ordinary distro")
	}
	n, e := compareDebian("1:1.0-1+deb12u2", "1:1.0-1+deb12u1")
	if e != nil || n <= 0 {
		t.Fatal("backport order")
	}
	if packageName("npm", "sample") != packageName("pypi", "sample") {
		t.Fatal("fixture must use same package spelling")
	}
	m, e := Open(fakeConfig("one"), t.TempDir(), Options{Now: func() time.Time { return instant }})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if _, e = m.ImportAdvisories("vendor", snap(t, instant)); e != nil {
		t.Fatal(e)
	}
	doc := inv(t, "one", "1.0.0", instant)
	doc.Format = FormatPip
	doc.Document, _ = json.Marshal("sample==1.0.0")
	if _, e = m.ImportInventory(doc); e != nil {
		t.Fatal(e)
	}
	p, _ := m.Findings(Query{})
	for _, f := range p.Items {
		if f.Status == StatusAffected || f.Status == StatusNoFix {
			t.Fatal("unrelated ecosystem")
		}
	}
}
func TestIncompleteFeedAndWithdrawal(t *testing.T) {
	now := instant
	m, e := Open(fakeConfig("one"), t.TempDir(), Options{Now: func() time.Time { return now }})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	raw := snap(t, now)
	if _, e = m.ImportAdvisories("vendor", raw); e != nil {
		t.Fatal(e)
	}
	if _, e = m.ImportInventory(inv(t, "one", "1.0.0", now)); e != nil {
		t.Fatal(e)
	}
	now = now.Add(time.Hour)
	r, e := m.ImportAdvisories("vendor", fixture(t, map[string]any{"format": SnapshotFormat, "feed": "vendor", "complete": true, "generated_at": now, "advisories": []any{"invalid"}}))
	if e != nil || r.Complete || r.Skipped != 1 {
		t.Fatalf("%+v %v", r, e)
	}
	if m.Summary().Affected.Assets != 1 {
		t.Fatal("partial catalog claimed resolution")
	}
	now = now.Add(time.Hour)
	withdrawn := map[string]any{"id": "TEST-PACKAGE-1", "published": instant, "modified": now, "withdrawn": now}
	_, e = m.ImportAdvisories("vendor", fixture(t, map[string]any{"format": SnapshotFormat, "feed": "vendor", "complete": true, "generated_at": now, "advisories": []any{withdrawn}}))
	if e != nil {
		t.Fatal(e)
	}
	p, _ := m.Findings(Query{})
	for _, f := range p.Items {
		if f.Status == StatusAffected || f.Status == StatusNoFix || f.Status == StatusRemediated {
			t.Fatalf("withdrawal is not active or a repair: %+v", f)
		}
	}
}
func TestBoundedQuery(t *testing.T) {
	q := Query{Limit: 999999}
	if q.normalise() == nil {
		t.Fatal("unbounded query")
	}
	if safeLink("http://example.invalid/doc") != "" || safeLink("https://u:p@example.invalid/doc") != "" || strings.HasPrefix(safeLink("https://example.invalid/ok"), "http:") {
		t.Fatal("unexpected advisory link")
	}
}
func TestRemainingInputAdapters(t *testing.T) {
	for _, v := range []struct {
		format, kind, os, release string
		doc                       any
		expect                    int
		partial                   bool
	}{
		{FormatSPDX, "application", "", "", map[string]any{"spdxVersion": "SPDX-2.3", "packages": []any{map[string]any{"name": "sample", "versionInfo": "1.0.0", "externalRefs": []map[string]string{{"referenceType": "purl", "referenceLocator": "pkg:npm/sample@1.0.0"}}}}}, 1, false},
		{FormatRPM, "host", "rocky", "9", "example\t0\t1.0\t2.el9\tx86_64\texample-1.0-2.el9.src.rpm", 1, false},
		{FormatAPK, "host", "alpine", "3.20", "P:example\nV:1.0-r1\nA:x86_64\n", 1, false},
		{FormatContainer, "image", "", "", map[string]any{"digest": "sha256:" + strings.Repeat("a", 64), "manifest": map[string]any{"schemaVersion": 2, "layers": []any{map[string]string{"digest": "sha256:" + strings.Repeat("b", 64)}}}}, 0, true},
	} {
		t.Run(v.format, func(t *testing.T) {
			r, e := parseInventory(Import{Format: v.format, OS: v.os, OSVersion: v.release, Document: fixture(t, v.doc)}, AssetConfig{ID: "node", Kind: v.kind})
			if e != nil || len(r.components) != v.expect || r.incomplete != v.partial {
				t.Fatalf("%+v %v", r, e)
			}
		})
	}
}
