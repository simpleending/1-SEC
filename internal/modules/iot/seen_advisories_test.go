package iot

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// startAlone starts the module and ends its own look at the advisories, so that
// only the test looks.
func startAlone(t *testing.T, folder string, settings map[string]any) (*Shield, *capturingPipeline) {
	t.Helper()
	s, cp := startIn(t, folder, settings)
	s.cancel()
	s.seenAdvice.watch.Wait()
	return s, cp
}

func TestSeenDevicesAreComparedWithAdvisories(t *testing.T) {
	folder, advisories := t.TempDir(), t.TempDir()
	saveFile(t, advisories, "a.json", advisory("ACME-1", "final", acmeTree, `[{"cve":"CVE-2026-0001","product_status":{"known_affected":["P10"],"fixed":["P11"]}}]`))
	settings := map[string]any{"device_list": true, "csaf_advisories": advisories}
	s, cp := startAlone(t, folder, settings)
	now := time.Now().Add(time.Hour)
	look := func(alerts int, label string) {
		t.Helper()
		now = now.Add(4 * time.Hour)
		s.lookAtSeenDevices(now)
		if got := cp.ofType("device_advisory_match"); len(got) != alerts {
			t.Fatalf("%s: %d alerts, want %d: %+v", label, len(got), alerts, got)
		}
	}
	look(0, "nothing seen")

	tell := func(ip, vendor, model, version string) {
		send(t, s, event("device_activity", ip, "", "vendor", vendor, "model", model, "firmware_version", version, "reported_by", "zeek"))
	}
	tell("10.0.0.1", "Acme", "PLC 9", "1.0")
	tell("10.0.0.2", "Acme", "PLC 9", "1.1")
	tell("10.0.0.3", "Acme", "PLC-9", "1.0") // a similar name is a hint only
	tell("10.0.0.4", "Acme", "PLC 9", "")
	look(1, "first reading")
	alert := cp.ofType("device_advisory_match")[0]
	if !alert.ObservationOnly || alert.Severity.String() != "MEDIUM" || !strings.Contains(alert.Description, `1 of the devices`) || !strings.Contains(alert.Description, `"10.0.0.1" (Acme PLC 9, version 1.0: ACME-1)`) {
		t.Errorf("alert %+v", alert)
	}
	got := rows(t, s)
	for ip, want := range map[string]string{"10.0.0.1": statusAffected, "10.0.0.2": statusFixed, "10.0.0.3": statusUnknown} {
		if a := got[ip].Advice; a == nil || a.State != want {
			t.Errorf("%s: %+v, want %s", ip, a, want)
		}
	}
	if got["10.0.0.4"].Advice != nil {
		t.Error("a device without a version was judged")
	}
	view, err := s.Devices("10.0.0.3", 0)
	if err != nil || !view.Advised || view.AdviceProblem != "" || !slices.Equal(view.Devices[0].Advice.Similar, []string{"Acme: PLC 9"}) {
		t.Errorf("%+v %v", view, err)
	}

	look(1, "nothing new")
	tell("10.0.0.5", "Acme", "PLC 9", "1.0")
	s.lookAtSeenDevices(now.Add(time.Minute)) // no reading is due for a known product
	if len(cp.ofType("device_advisory_match")) != 1 {
		t.Error("a known product was read again")
	}
	saveFile(t, advisories, "b.json", advisory("ACME-2", "final", acmeTree, `[{"cve":"CVE-2026-0002","product_status":{"known_affected":["P11"]}}]`))
	look(2, "new advisory")
	if text := cp.ofType("device_advisory_match")[1].Description; !strings.Contains(text, "2 of the devices") || !strings.Contains(text, `"10.0.0.2" (Acme PLC 9, version 1.1: ACME-2)`) || strings.Contains(text, `"10.0.0.1"`) {
		t.Errorf("second alert %q", text)
	}

	// A broken folder keeps the results and says so.
	for _, name := range []string{"a.json", "b.json"} {
		if err := os.Remove(filepath.Join(advisories, name)); err != nil {
			t.Fatal(err)
		}
	}
	look(2, "empty folder")
	if view, _ := s.Devices("10.0.0.1", 0); view.AdviceProblem == "" || view.Devices[0].Advice.State != statusAffected {
		t.Errorf("%+v", view)
	}

	// After a restart the same devices are not told again.
	saveFile(t, advisories, "a.json", advisory("ACME-1", "final", acmeTree, `[{"cve":"CVE-2026-0001","product_status":{"known_affected":["P10"]}}]`))
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	s, cp = startAlone(t, folder, settings)
	look(0, "after a restart")
	if rows(t, s)["10.0.0.1"].Advice.State != statusAffected {
		t.Error("the result is gone after a restart")
	}
}

func TestHalfCopiedAdvisoryIsNotToldAgain(t *testing.T) {
	advisories := t.TempDir()
	good := advisory("ACME-1", "final", acmeTree, `[{"cve":"CVE-2026-0001","product_status":{"known_affected":["P10"]}}]`)
	saveFile(t, advisories, "a.json", good)
	saveFile(t, advisories, "b.json", advisory("ACME-2", "final", acmeTree, `[{"cve":"CVE-2026-0002","product_status":{"known_affected":["P11"]}}]`))
	s, cp := startAlone(t, t.TempDir(), map[string]any{"device_list": true, "csaf_advisories": advisories})
	send(t, s, event("device_activity", "10.0.0.1", "", "vendor", "Acme", "model", "PLC 9", "firmware_version", "1.0", "reported_by", "zeek"))
	now := time.Now().Add(time.Hour)
	for _, text := range []string{good, good[:len(good)/2], good} {
		saveFile(t, advisories, "a.json", text)
		now = now.Add(4 * time.Hour)
		s.lookAtSeenDevices(now)
		if half := s.seenAdvice.problem != ""; half != (text != good) {
			t.Fatalf("problem %q", s.seenAdvice.problem)
		}
	}
	if got := cp.ofType("device_advisory_match"); len(got) != 1 {
		t.Errorf("%d alerts: %+v", len(got), got)
	}
}

func TestManyNewNamesDoNotReadTheFolderEachTime(t *testing.T) {
	advisories := t.TempDir()
	saveFile(t, advisories, "a.json", advisory("ACME-1", "final", acmeTree, `[]`))
	s, _ := startAlone(t, t.TempDir(), map[string]any{"device_list": true, "csaf_advisories": advisories})
	now := time.Now().Add(time.Hour)
	say := func(version string) {
		send(t, s, event("device_activity", "10.0.0.1", "", "vendor", "Acme", "model", "PLC 9", "firmware_version", version, "reported_by", "zeek"))
	}
	say("1")
	s.lookAtSeenDevices(now)
	read := s.seenAdvice.read
	say("2")
	s.lookAtSeenDevices(now.Add(time.Minute))
	if !s.seenAdvice.read.Equal(read) || rows(t, s)["10.0.0.1"].Advice != nil {
		t.Error("the folder was read again at once")
	}
	s.lookAtSeenDevices(now.Add(11 * time.Minute))
	if s.seenAdvice.read.Equal(read) || rows(t, s)["10.0.0.1"].Advice == nil {
		t.Error("the new version was never compared")
	}
}

func TestInventoryWinsOverWhatADeviceSays(t *testing.T) {
	dir, advisories := t.TempDir(), t.TempDir()
	saveFile(t, advisories, "a.json", advisory("ACME-1", "final", acmeTree, `[{"cve":"CVE-2026-0001","product_status":{"known_affected":["P10"]}}]`))
	saveFile(t, dir, "devices.json", `{"devices":[{"id":"plc-1","ip":"10.0.0.1","vendor":"Acme","model":"PLC 9","firmware_version":"1.1"}]}`)
	s, cp := startIn(t, t.TempDir(), map[string]any{"device_list": true, "csaf_advisories": advisories, "device_inventory": filepath.Join(dir, "devices.json")})
	send(t, s, event("device_activity", "10.0.0.1", "", "vendor", "Acme", "model", "PLC 9", "firmware_version", "1.0", "reported_by", "zeek"))
	s.lookAtSeenDevices(time.Now().Add(time.Hour))
	if got := cp.ofType("device_advisory_match"); len(got) != 0 || rows(t, s)["10.0.0.1"].Advice != nil {
		t.Errorf("a device of the inventory was judged twice: %+v", got)
	}
}

func TestAdvisoriesNeedDevices(t *testing.T) {
	for name, settings := range map[string]map[string]any{
		"no devices": {"csaf_advisories": t.TempDir()},
		"no files":   {"csaf_advisories": t.TempDir(), "device_list": true},
	} {
		if _, err := loadDeclaredInventory(settings); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
