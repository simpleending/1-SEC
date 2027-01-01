package quantumcrypto

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func startConfigured(t *testing.T, settings map[string]interface{}) (*Monitor, *capturingPipeline, error) {
	t.Helper()
	cp := makeCapturingPipeline()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	m := New()
	err := m.Start(context.Background(), nil, cp.pipeline, cfg)
	t.Cleanup(func() { _ = m.Stop() })
	return m, cp, err
}

func (cp *capturingPipeline) ofType(kind string) []*core.Alert {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	var out []*core.Alert
	for _, a := range cp.alerts {
		if a.Type == kind {
			out = append(out, a)
		}
	}
	return out
}

func cbomSettings(path string) map[string]interface{} {
	return map[string]interface{}{"cbom": map[string]interface{}{"file": path, "check_seconds": 86400}}
}

func writeCBOM(t *testing.T, path, content string, modified time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, modified, modified); err != nil {
		t.Fatal(err)
	}
}

func algorithm(name, properties string) string {
	return fmt.Sprintf(`{"type":"cryptographic-asset","name":%q,"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{%s}}}`, name, properties)
}

func certificate(properties string) string {
	return `{"type":"cryptographic-asset","name":"cert","cryptoProperties":{"assetType":"certificate","certificateProperties":{` + properties + `}}}`
}

func document(created string, components ...string) string {
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"timestamp":%q},"components":[%s]}`, created, strings.Join(components, ","))
}

func inDays(n int) string {
	return time.Now().UTC().Add(time.Duration(n)*24*time.Hour + time.Hour).Format(time.RFC3339)
}

func TestCBOMOffByDefault(t *testing.T) {
	m, cp, err := startConfigured(t, map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if m.CBOMStatus().Configured || cp.count() != 0 {
		t.Fatalf("unconfigured feature changed output: %v", cp.alertTitles())
	}
}

func TestCBOMImport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cbom.json")
	writeCBOM(t, path, document(inDays(-10),
		algorithm("RSA-2048", `"parameterSetIdentifier":"2048","nistQuantumSecurityLevel":0`),
		algorithm("ECDSA", `"nistQuantumSecurityLevel":3`), // name wins; conflict
		algorithm("KeyAgreementX", `"curve":"P-256"`),      // the curve gives it away
		algorithm("House cipher", `"nistQuantumSecurityLevel":0`),
		algorithm("AES", `"parameterSetIdentifier":"256","nistQuantumSecurityLevel":5`),
		algorithm("ML-KEM-768", ``),
		algorithm("SHA-384", `"nistQuantumSecurityLevel":4`),   // safe only by the document's word
		algorithm("ML-DSA-65", `"nistQuantumSecurityLevel":0`), // conflict: not counted as safe
		algorithm("Mystery", ``),
		algorithm("Mystery 2", `"nistQuantumSecurityLevel":9`),
		certificate(`"notValidAfter":"`+inDays(-3)+`"`),
		certificate(`"notValidAfter":"`+inDays(10)+`"`),
		certificate(`"notValidAfter":"`+inDays(300)+`"`),
		certificate(`"subjectName":"CN=x"`),
		`{"type":"cryptographic-asset","name":"tls","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3"}}}`,
		`{"type":"cryptographic-asset","name":"key","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key","value":"TOPSECRETKEY"}}}`,
		`{"type":"cryptographic-asset","name":"odd","cryptoProperties":{"assetType":"hologram"}}`,
		`{"type":"cryptographic-asset","name":"bare"}`,
		algorithm("Broken", `"nistQuantumSecurityLevel":"three"`),
		`{"type":"library","name":"openssl","components":[`+algorithm("Ed25519", ``)+`]}`,
	), time.Now())
	m, cp, err := startConfigured(t, cbomSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	s := m.CBOMStatus()
	if s.AssetsByType["algorithm"] != 11 || s.AssetsByType["certificate"] != 4 || s.AssetsByType["protocol"] != 1 || s.AssetsByType["related-crypto-material"] != 1 || s.Unsupported != 3 {
		t.Errorf("assets %v, unsupported %d", s.AssetsByType, s.Unsupported)
	}
	if s.QuantumVulnerable != 5 || s.QuantumSafe != 3 || s.SafeByDocumentOnly != 1 || s.QuantumUnknown != 3 || s.Conflicting != 2 {
		t.Errorf("algorithms %+v", s)
	}
	if s.CertificatesExpired != 1 || s.CertificatesExpiring != 1 || s.CertificatesUndated != 1 {
		t.Errorf("certificates %+v", s)
	}
	if !s.AgeKnown || s.Stale || int(s.Age.Hours()/24) != 9 {
		t.Errorf("age %v known %v stale %v", s.Age, s.AgeKnown, s.Stale)
	}
	alerts := cp.ofType("cbom_summary")
	if len(alerts) != 1 || cp.count() != 1 || !alerts[0].ObservationOnly || alerts[0].Severity != core.SeverityMedium {
		t.Fatalf("want one advisory summary, got %v", cp.alertTitles())
	}
	if strings.Contains(fmt.Sprintf("%+v %+v", *alerts[0], s), "TOPSECRETKEY") {
		t.Fatal("key material leaked")
	}
	// Certificates keep aging without a new document.
	if later := m.cbom.status(time.Now().Add(20 * 24 * time.Hour)); later.CertificatesExpired != 2 {
		t.Errorf("expiry is frozen at import: %+v", later)
	}
}

func TestCBOMAgeUnknown(t *testing.T) {
	for name, content := range map[string]string{
		"missing": `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}`,
		"future":  document(inDays(5)),
	} {
		doc, err := parseCBOM([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		s := (&cbomMonitor{doc: doc, staleAfter: time.Hour}).status(time.Now())
		if s.AgeKnown || !s.Stale {
			t.Errorf("%s timestamp was treated as current: %+v", name, s)
		}
	}
}

func TestCBOMReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cbom.json")
	start := time.Now().Add(-time.Hour)
	first := document(inDays(-1), algorithm("RSA", ``))
	writeCBOM(t, path, first, start)
	m, cp, err := startConfigured(t, cbomSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	writeCBOM(t, path, first, start.Add(time.Minute)) // touched, same content
	m.checkCBOM()
	if n := len(cp.ofType("cbom_summary")); n != 1 {
		t.Fatalf("unchanged document reported %d times", n)
	}
	writeCBOM(t, path, document(inDays(-1), algorithm("RSA", ``), algorithm("ECDH", ``)), start.Add(2*time.Minute))
	m.checkCBOM()
	m.checkCBOM()
	if n := len(cp.ofType("cbom_summary")); n != 2 || m.CBOMStatus().QuantumVulnerable != 2 {
		t.Fatalf("changed document: %d summaries, %+v", n, m.CBOMStatus())
	}
	writeCBOM(t, path, `{"bomFormat":`, start.Add(3*time.Minute))
	m.checkCBOM()
	m.checkCBOM()
	s := m.CBOMStatus()
	if len(cp.ofType("cbom_reload_failed")) != 1 || s.LastError == "" || s.QuantumVulnerable != 2 {
		t.Fatalf("bad reload: alerts %v, %+v", cp.alertTitles(), s)
	}
}

func TestCBOMRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	n := 0
	with := func(content string) map[string]interface{} {
		n++
		path := filepath.Join(dir, fmt.Sprintf("%d.json", n))
		writeCBOM(t, path, content, time.Now())
		return cbomSettings(path)
	}
	good := document(inDays(-1), algorithm("RSA", ``))
	bigFile := filepath.Join(dir, "big")
	writeCBOM(t, bigFile, "", time.Now())
	if err := os.Truncate(bigFile, maxCBOMBytes+1); err != nil {
		t.Fatal(err)
	}
	deep := algorithm("RSA", ``)
	for i := 0; i < maxCBOMDepth+1; i++ {
		deep = `{"type":"library","name":"x","components":[` + deep + `]}`
	}
	typo := with(good)
	typo["cbom"].(map[string]interface{})["stale_days"] = 3
	for name, settings := range map[string]map[string]interface{}{
		"missing":     cbomSettings(filepath.Join(dir, "none")),
		"folder":      cbomSettings(dir),
		"oversized":   cbomSettings(bigFile),
		"no file":     {"cbom": map[string]interface{}{}},
		"not a block": {"cbom": "cbom.json"},
		"typo":        typo,
		"old version": with(strings.Replace(good, `"1.6"`, `"1.5"`, 1)),
		"spdx":        with(`{"spdxVersion":"SPDX-2.3"}`),
		"xml":         with(`<bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>`),
		"bad time":    with(document("yesterday")),
		"too deep":    with(document(inDays(-1), deep)),
		"too many":    with(document(inDays(-1), strings.TrimSuffix(strings.Repeat(`{"type":"cryptographic-asset"},`, maxCBOMAssets+1), ","))),
	} {
		if _, _, err := startConfigured(t, settings); err == nil {
			t.Errorf("%s: start must fail", name)
		}
	}
	if _, _, err := startConfigured(t, with(good)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestCBOMWatcherPicksUpNewDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cbom.json")
	writeCBOM(t, path, document(inDays(-1), algorithm("RSA", ``)), time.Now().Add(-time.Hour))
	settings := cbomSettings(path)
	settings["cbom"].(map[string]interface{})["check_seconds"] = 1
	m, _, err := startConfigured(t, settings)
	if err != nil {
		t.Fatal(err)
	}
	writeCBOM(t, path, document(inDays(-1), algorithm("RSA", ``), algorithm("ECDH", ``)), time.Now())
	for deadline := time.Now().Add(20 * time.Second); m.CBOMStatus().QuantumVulnerable != 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the watcher did not pick up the new document")
		}
	}
}

func TestCBOMReportsCertificatesThatComeClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cbom.json")
	writeCBOM(t, path, document(inDays(-1), certificate(`"notValidAfter":"`+inDays(40)+`"`)), time.Now())
	m, cp, err := startConfigured(t, cbomSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	m.checkCBOM()
	if n := len(cp.ofType("cbom_certificates_expiring")); n != 0 {
		t.Fatalf("%d early alerts", n)
	}
	for _, days := range []int{20, 20, -1, -1} { // time passes, the document stays the same
		m.cbom.mu.Lock()
		m.cbom.doc.certDates[0].end = time.Now().AddDate(0, 0, days)
		m.cbom.mu.Unlock()
		m.checkCBOM()
	}
	if n := len(cp.ofType("cbom_certificates_expiring")); n != 2 {
		t.Fatalf("%d alerts, want one for close and one for expired", n)
	}
}

func TestCommonAlgorithmNamesAreVulnerable(t *testing.T) {
	for _, name := range []string{"RSASSA-PSS", "RSAES-OAEP", "EdDSA", "FFDH", "secp256k1"} {
		if !classifyQuantumVulnerability(name, 0, "").Vulnerable {
			t.Errorf("%s is not counted", name)
		}
	}
}

func TestCBOMExpiryIsReportedWhileTheFileIsMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cbom.json")
	writeCBOM(t, path, document(inDays(-1), certificate(`"notValidAfter":"`+inDays(40)+`"`)), time.Now())
	m, cp, err := startConfigured(t, cbomSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m.checkCBOM()
	m.cbom.mu.Lock()
	m.cbom.doc.certDates[0].end = time.Now().AddDate(0, 0, -1)
	m.cbom.mu.Unlock()
	m.checkCBOM()
	m.checkCBOM()
	if got := len(cp.ofType("cbom_certificates_expiring")); got != 1 {
		t.Fatalf("%d expiry alerts", got)
	}
}

func TestNamedFiniteFieldGroupsAreVulnerable(t *testing.T) {
	for _, name := range []string{"ffdhe2048", "FFDHE3072"} {
		if !classifyQuantumVulnerability(name, 0, "").Vulnerable {
			t.Errorf("%s is not counted as vulnerable", name)
		}
	}
}
