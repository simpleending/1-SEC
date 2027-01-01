package iot

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func startConfigured(t *testing.T, settings map[string]interface{}) (*Shield, *capturingPipeline, error) {
	t.Helper()
	cp := makeCapturingPipeline()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	s := New()
	err := s.Start(context.Background(), nil, cp.pipeline, cfg)
	t.Cleanup(func() { _ = s.Stop() })
	return s, cp, err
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

func saveFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func daysAgo(n int) string {
	return time.Now().UTC().Add(-time.Duration(n) * 24 * time.Hour).Format(time.RFC3339)
}

func sampleInventory(t *testing.T, dir string) string {
	return saveFile(t, dir, "inventory.json", fmt.Sprintf(`{"devices":[
 {"id":"plc-1","ip":"10.0.0.1","mac":"00:11:22:33:44:01","vendor":"Acme","model":"PLC 9","firmware_version":"1.0","firmware_date":%q,"observed_at":%q,"source":"asset register"},
 {"id":"plc-2","ip":"10.0.0.2","mac":"00-11-22-33-44-02","vendor":"Acme","model":"PLC 9","firmware_version":"1.1","observed_at":%q},
 {"id":"cam-1","mac":"00:11:22:33:44:03","vendor":"Acme","model":"Camera"},
 {"id":"cam-2","ip":"10.0.0.4","vendor":"acme","model":"PLC 9","firmware_version":"1.0","observed_at":%q}
]}`, daysAgo(400)[:10], daysAgo(2), daysAgo(100), time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339)))
}

func deviceEvent(kind, ip, mac, firmware string) *core.SecurityEvent {
	e := core.NewSecurityEvent("sensor", kind, core.SeverityInfo, "device")
	e.SourceIP = ip
	if mac != "" {
		e.Details["mac_address"] = mac
	}
	if firmware != "" {
		e.Details["firmware_version"] = firmware
	}
	return e
}

func TestDeviceInventoryOffByDefault(t *testing.T) {
	s, cp, err := startConfigured(t, map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.HandleEvent(deviceEvent("iot_traffic", "10.0.0.99", "", "9"))
	if s.DeviceInventoryStatus().Configured || cp.count() != 0 {
		t.Fatalf("unconfigured feature changed output: %v", cp.alertTitles())
	}
}

func TestDeviceInventoryReportsAges(t *testing.T) {
	s, _, err := startConfigured(t, map[string]interface{}{"device_inventory": sampleInventory(t, t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	st := s.DeviceInventoryStatus()
	if st.Devices != 4 || st.StaleDevices != 1 || st.UndatedDevices != 2 || st.FirmwareAgeKnown != 1 || st.FirmwareAgeUnknown != 3 || st.OldestFirmwareDays != 400 {
		t.Fatalf("status %+v", st)
	}
	if st.UnknownFields["firmware_version"] != 1 || st.UnknownFields["ip"] != 1 || st.UnknownFields["source"] != 3 {
		t.Fatalf("unknown fields %v", st.UnknownFields)
	}
	if st.Rows[0].ObservedAgeDays != 2 || st.Rows[3].ObservedAgeDays != -1 || st.AdvisoriesConfigured || st.Rows[0].AdvisoryState != "" {
		t.Fatalf("rows %+v", st.Rows)
	}
}

func TestDeviceInventoryEvents(t *testing.T) {
	s, cp, err := startConfigured(t, map[string]interface{}{"device_inventory": sampleInventory(t, t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	step := func(name string, e *core.SecurityEvent, address, firmware int) {
		t.Helper()
		a, f := len(cp.ofType("device_not_in_inventory")), len(cp.ofType("device_inventory_firmware_difference"))
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if got := len(cp.ofType("device_not_in_inventory")) - a; got != address {
			t.Errorf("%s: %d address alerts, want %d", name, got, address)
		}
		if got := len(cp.ofType("device_inventory_firmware_difference")) - f; got != firmware {
			t.Errorf("%s: %d firmware alerts, want %d", name, got, firmware)
		}
	}
	step("known", deviceEvent("device_connect", "10.0.0.1", "00:11:22:33:44:01", "1.0"), 0, 0)
	step("mapped address", deviceEvent("device_activity", "::ffff:10.0.0.1", "", ""), 0, 0)
	step("other mac spelling", deviceEvent("device_activity", "10.0.0.2", "0011.2233.4402", ""), 0, 0)
	step("inventory has no ip", deviceEvent("device_activity", "10.9.9.9", "00:11:22:33:44:03", "5"), 0, 0)
	step("inventory has no mac", deviceEvent("device_activity", "10.0.0.4", "00:11:22:33:44:99", ""), 0, 0)
	step("unlisted", deviceEvent("iot_traffic", "10.0.0.77", "", ""), 1, 0)
	step("unlisted again", deviceEvent("iot_traffic", "10.0.0.77", "", ""), 0, 0)
	step("listed ip, other mac", deviceEvent("device_connect", "10.0.0.1", "00:11:22:33:44:88", ""), 1, 0)
	step("listed mac, other ip", deviceEvent("device_connect", "10.0.0.50", "00:11:22:33:44:01", ""), 1, 0)
	step("two devices", deviceEvent("device_connect", "10.0.0.1", "00:11:22:33:44:02", "7.7"), 1, 0)
	step("firmware differs", deviceEvent("device_activity", "10.0.0.1", "", "2.0"), 0, 1)
	step("firmware check differs", deviceEvent("firmware_check", "10.0.0.2", "", "3.0"), 0, 1)
	byID := deviceEvent("firmware_check", "", "", "4.0")
	byID.Details["device_id"] = "plc-1"
	step("by id only", byID, 0, 1)
	for _, a := range append(cp.ofType("device_not_in_inventory"), cp.ofType("device_inventory_firmware_difference")...) {
		if !a.ObservationOnly {
			t.Errorf("%q could trigger a response against a device", a.Title)
		}
	}
	st := s.DeviceInventoryStatus()
	if st.EventsUnlisted != 5 || st.EventsDifferent != 3 || st.EventsWithoutAddress != 1 {
		t.Fatalf("counters %+v", st)
	}
}

func advisory(id, status, tree, vulns string) string {
	return fmt.Sprintf(`{"document":{"csaf_version":"2.0","category":"csaf_security_advisory","publisher":{"namespace":"https://acme.example"},"tracking":{"id":%q,"status":%q}},"product_tree":%s,"vulnerabilities":%s}`, id, status, tree, vulns)
}

const acmeTree = `{"branches":[{"category":"vendor","name":"Acme","branches":[{"category":"product_family","name":"PLCs","branches":[{"category":"product_name","name":"PLC 9","branches":[
 {"category":"product_version","name":"1.0","product":{"name":"a","product_id":"P10"}},
 {"category":"product_version","name":"1.1","product":{"name":"b","product_id":"P11"}},
 {"category":"product_version_range","name":"vers:generic/<2","product":{"name":"c","product_id":"PR"}}]}]}]}]}`

func TestCSAFLinks(t *testing.T) {
	dir := t.TempDir()
	advisories := filepath.Join(dir, "csaf")
	if err := os.Mkdir(advisories, 0o700); err != nil {
		t.Fatal(err)
	}
	saveFile(t, advisories, "a.json", advisory("ACME-1", "final", acmeTree, `[
 {"cve":"CVE-2026-0001","product_status":{"known_affected":["P10"],"fixed":["P11"],"recommended":["P11"]}},
 {"cve":"CVE-2026-0002","product_status":{"known_not_affected":["P11"],"known_affected":["PR"]}}]`))
	saveFile(t, advisories, "b.json", advisory("ACME-2", "draft", acmeTree, `[{"cve":"CVE-2026-0003","product_status":{"known_affected":["P11"]}}]`))
	saveFile(t, advisories, "a.json.sha256", "ignored")
	s, cp, err := startConfigured(t, map[string]interface{}{"device_inventory": sampleInventory(t, dir), "csaf_advisories": advisories})
	if err != nil {
		t.Fatal(err)
	}
	st := s.DeviceInventoryStatus()
	got := map[string]DeviceStatus{}
	for _, row := range st.Rows {
		got[row.ID] = row
	}
	// cam-2 is "acme" in lower case: close, but not exact, so it stays unknown.
	for id, want := range map[string]string{"plc-1": "affected", "plc-2": "fixed", "cam-1": "unknown", "cam-2": "unknown"} {
		if got[id].AdvisoryState != want {
			t.Errorf("%s: %q, want %q", id, got[id].AdvisoryState, want)
		}
	}
	// The second one lists "before 2" as affected.
	if links := got["plc-1"].AdvisoryLinks; len(links) != 2 || links[0] != (AdvisoryLink{"ACME-1", "CVE-2026-0001", "affected"}) || links[1].Status != "affected" {
		t.Errorf("links %+v", links)
	}
	if len(got["plc-2"].AdvisoryLinks) != 2 || st.Advisories != 1 || st.AdvisoriesDraftSkipped != 1 || st.AdvisoryStates["unknown"] != 2 {
		t.Errorf("status %+v", st)
	}
	alerts := cp.ofType("device_advisory_match")
	if len(alerts) != 1 || !alerts[0].ObservationOnly || !strings.Contains(alerts[0].Description, `"plc-1"`) || strings.Contains(alerts[0].Description, "plc-2") {
		t.Fatalf("alerts %v", cp.alertTitles())
	}
	if alerts[0].Names()["plc-1"] != "host" {
		t.Error("the device in the text is not noted as a name")
	}
}

func linkOne(t *testing.T, tree, vulns string) string {
	t.Helper()
	dir := t.TempDir()
	device := &declaredDevice{ID: "d", Vendor: "Acme", Model: "PLC 9", Firmware: "1.0"}
	if _, err := linkAdvisories(saveFile(t, dir, "a.json", advisory("A", "final", tree, vulns)), []*declaredDevice{device}); err != nil {
		t.Fatal(err)
	}
	return device.links.state()
}

func TestCSAFStaysUnknownWhenNotExact(t *testing.T) {
	affected := `[{"cve":"CVE-1","product_status":{"known_affected":["P10"]}}]`
	if got := linkOne(t, acmeTree, affected); got != statusAffected {
		t.Fatalf("control: %s", got)
	}
	qualified := strings.Replace(acmeTree, `"category":"product_family","name":"PLCs"`, `"category":"architecture","name":"arm"`, 1)
	for name, state := range map[string]string{
		"extra qualifier": linkOne(t, qualified, affected),
		"unclear range":   linkOne(t, strings.Replace(acmeTree, "vers:generic/<2", "<2.0_CFR_3", 1), `[{"cve":"CVE-1","product_status":{"fixed":["PR"]}}]`),
		"investigating":   linkOne(t, acmeTree, `[{"cve":"CVE-1","product_status":{"under_investigation":["P10"]}},{"cve":"CVE-2","product_status":{"fixed":["P10"]}}]`),
		"contradiction":   linkOne(t, acmeTree, `[{"cve":"CVE-1","product_status":{"fixed":["P10"],"known_not_affected":["P10"]}}]`),
		"no statement":    linkOne(t, acmeTree, `[]`),
	} {
		if state != statusUnknown {
			t.Errorf("%s: %s, want unknown", name, state)
		}
	}
	for i := 0; i < 30; i++ { // map order must not decide a contradiction
		if got := linkOne(t, acmeTree, `[{"cve":"CVE-1","product_status":{"fixed":["P10"],"known_affected":["P10"],"known_not_affected":["P10"]}}]`); got != statusAffected {
			t.Fatalf("contradiction hid an affected version: %s", got)
		}
	}
}

func TestDeviceLinksKeepAffectedWhenFull(t *testing.T) {
	var l advisoryLinks
	for i := 0; i < maxDeviceLinks+10; i++ {
		l.add(AdvisoryLink{Vulnerability: fmt.Sprint(i), Status: statusFixed})
	}
	l.add(AdvisoryLink{Vulnerability: "bad", Status: statusAffected})
	if len(l.rows) != maxDeviceLinks || l.omitted != 11 || l.rows[0].Vulnerability != "bad" || l.state() != statusAffected {
		t.Fatalf("%d rows, %d omitted, first %+v", len(l.rows), l.omitted, l.rows[0])
	}
}

func TestDeviceInventoryStatusIsBounded(t *testing.T) {
	devices := make([]map[string]string, maxInventoryRows+50)
	for i := range devices {
		devices[i] = map[string]string{"id": fmt.Sprint(i), "ip": fmt.Sprintf("10.0.%d.%d", i>>8, i&255)}
	}
	data, _ := json.Marshal(map[string]interface{}{"devices": devices})
	inv, err := parseDeclaredInventory(data)
	if err != nil {
		t.Fatal(err)
	}
	if st := inv.status(time.Now()); len(st.Rows) != maxInventoryRows || st.RowsOmitted != 50 || st.Devices != len(devices) {
		t.Fatalf("%d rows, %d omitted", len(st.Rows), st.RowsOmitted)
	}
}

func TestDeviceInventoryRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	good := sampleInventory(t, dir)
	n := 0
	inventory := func(content string) map[string]interface{} {
		n++
		return map[string]interface{}{"device_inventory": saveFile(t, dir, fmt.Sprintf("bad%d.json", n), content)}
	}
	big := saveFile(t, dir, "big.json", "")
	if err := os.Truncate(big, maxInventoryBytes+1); err != nil {
		t.Fatal(err)
	}
	cases := map[string]map[string]interface{}{
		"missing":            {"device_inventory": filepath.Join(dir, "none")},
		"folder":             {"device_inventory": dir},
		"oversized":          {"device_inventory": big},
		"not text":           {"device_inventory": 4},
		"bad days":           {"device_inventory": good, "device_inventory_stale_days": 0},
		"csaf alone":         {"csaf_advisories": dir},
		"broken":             inventory(`{"devices":[`),
		"none":               inventory(`{"devices":[]}`),
		"null device":        inventory(`{"devices":[null]}`),
		"trailing data":      inventory(`{"devices":[{"id":"a","ip":"10.0.0.1"}]} {}`),
		"unknown field":      inventory(`{"devices":[{"id":"a","ip":"10.0.0.1","firmwre":"1"}]}`),
		"no address":         inventory(`{"devices":[{"id":"a"}]}`),
		"bad ip":             inventory(`{"devices":[{"id":"a","ip":"10.0.0"}]}`),
		"bad mac":            inventory(`{"devices":[{"id":"a","mac":"zz"}]}`),
		"duplicate id":       inventory(`{"devices":[{"id":"a","ip":"10.0.0.1"},{"id":"a","ip":"10.0.0.2"}]}`),
		"duplicate ip":       inventory(`{"devices":[{"id":"a","ip":"10.0.0.1"},{"id":"b","ip":"::ffff:10.0.0.1"}]}`),
		"bad date":           inventory(`{"devices":[{"id":"a","ip":"10.0.0.1","firmware_date":"soon"}]}`),
		"control characters": inventory(`{"devices":[{"id":"a\nb","ip":"10.0.0.1"}]}`),
		"empty csaf folder":  {"device_inventory": good, "csaf_advisories": t.TempDir()},
	}
	for name, settings := range cases {
		if _, _, err := startConfigured(t, settings); err == nil {
			t.Errorf("%s: start must fail", name)
		}
	}
}

// A cut-off download must not leave the machine without protection.
func TestUnusableAdvisoriesAreSkippedAndReported(t *testing.T) {
	dir := t.TempDir()
	good := sampleInventory(t, dir)
	deep := strings.Repeat(`{"category":"product_family","name":"x","branches":[`, 40) + strings.Repeat(`]}`, 40)
	affected := `[{"cve":"CVE-2026-0001","product_status":{"known_affected":["P10"]}}]`
	safe := `[{"cve":"CVE-2026-0001","product_status":{"known_not_affected":["P10"]}}]`
	for name, files := range map[string][]string{
		"not json":  {`{"document":`},
		"csaf 2.1":  {strings.Replace(advisory("A", "final", `{}`, `[]`), `"2.0"`, `"2.1"`, 1)},
		"no status": {advisory("A", "", `{}`, `[]`)},
		"duplicate": {advisory("GOOD", "final", acmeTree, safe)},
		"deep tree": {advisory("A", "final", `{"branches":[`+deep+`]}`, `[]`)},
	} {
		folder := t.TempDir()
		for i, content := range append(files, advisory("GOOD", "final", acmeTree, affected)) {
			saveFile(t, folder, fmt.Sprintf("%d.json", i), content)
		}
		s, cp, err := startConfigured(t, map[string]interface{}{"device_inventory": good, "csaf_advisories": folder})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		st := s.DeviceInventoryStatus()
		if st.Advisories != 1 || st.AdvisoriesUnusable != 1 || st.AdvisoryProblem == "" || st.AdvisoryStates["affected"] != 1 || len(cp.ofType("csaf_advisories_unusable")) != 1 {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestASecondCopyOrRevisionKeepsTheAffectedResult(t *testing.T) {
	good := sampleInventory(t, t.TempDir())
	affected := advisory("A", "final", acmeTree, `[{"cve":"CVE-2026-0001","product_status":{"known_affected":["P10"]}}]`)
	safe := advisory("A", "final", acmeTree, `[{"cve":"CVE-2026-0001","product_status":{"known_not_affected":["P10"]}}]`)
	for name, c := range map[string]struct {
		files    []string
		unusable int
	}{
		"same download twice": {[]string{affected, affected}, 0},
		"two revisions":       {[]string{affected, safe}, 1},
	} {
		folder := t.TempDir()
		for i, content := range c.files {
			saveFile(t, folder, fmt.Sprintf("%d.json", i), content)
		}
		s, _, err := startConfigured(t, map[string]interface{}{"device_inventory": good, "csaf_advisories": folder})
		if err != nil {
			t.Fatal(err)
		}
		if st := s.DeviceInventoryStatus(); st.AdvisoryStates["affected"] != 1 || st.Advisories != 1 || st.AdvisoriesUnusable != c.unusable {
			t.Errorf("%s: %+v", name, st)
		}
	}
}
