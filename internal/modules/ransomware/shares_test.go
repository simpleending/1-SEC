package ransomware

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func samba(line string) *core.SecurityEvent {
	event := core.NewSecurityEvent("syslog", "syslog_event", core.SeverityInfo, line)
	event.Details["syslog_app"] = "smbd_audit"
	event.Details["syslog_hostname"] = "files"
	event.ObservationOnly = true
	return event
}

func windowsShare(path string) *core.SecurityEvent {
	event := core.NewSecurityEvent("winevents", "file_modified", core.SeverityInfo, "file changed over the network")
	event.SourceIP = "10.0.0.5"
	event.Details["path"], event.Details["user"] = `\\*\Data\`+path, "anna"
	event.Details["process_name"], event.Details["host_id"] = "network client 10.0.0.5", "FS1"
	return event
}

func shareModule(t *testing.T, more map[string]any) (*Interceptor, *canaryAlerts) {
	settings := map[string]any{"canary_state_file": filepath.Join(t.TempDir(), "s.json")}
	for k, v := range more {
		settings[k] = v
	}
	return startCanaryModule(t, settings)
}

func TestEncryptionOverAShare(t *testing.T) {
	const who = "anna|10.0.0.5|"
	for name, c := range map[string]struct {
		event func(n int, file string) []*core.SecurityEvent
		want  core.Severity
	}{
		"Samba, another spelling for each file": {func(n int, f string) []*core.SecurityEvent {
			return []*core.SecurityEvent{samba([]string{"anna", "ANNA", "Anna", "aNNa"}[n%4] + "|10.0.0.5|renameat|ok|" + f + "|" + f + ".k7x2q")}
		}, core.SeverityHigh},
		"Samba renames": {func(_ int, f string) []*core.SecurityEvent {
			return []*core.SecurityEvent{samba(who + "pwrite|ok|" + f), samba(who + "renameat|ok|" + f + "|" + f + ".k7x2q")}
		}, core.SeverityHigh},
		"Samba copies and deletes": {func(_ int, f string) []*core.SecurityEvent {
			return []*core.SecurityEvent{samba(who + "openat|ok|w|" + f + ".k7x2q"), samba(who + "pwrite|ok|" + f + ".k7x2q"), samba(who + "unlinkat|ok|" + f)}
		}, core.SeverityHigh},
		"old Samba, other order": {func(_ int, f string) []*core.SecurityEvent {
			return []*core.SecurityEvent{samba("smbd_audit: 10.0.0.5|anna|data|rename|ok|" + f + "|" + f + ".k7x2q")}
		}, core.SeverityHigh},
		"known family": {func(_ int, f string) []*core.SecurityEvent {
			return []*core.SecurityEvent{samba(who + "renameat|ok|" + f + "|" + f + ".lockbit")}
		}, core.SeverityCritical},
		"Windows": {func(_ int, f string) []*core.SecurityEvent {
			return []*core.SecurityEvent{windowsShare(f), windowsShare(f + ".k7x2q")}
		}, core.SeverityHigh},
		"Windows, known family": {func(_ int, f string) []*core.SecurityEvent {
			return []*core.SecurityEvent{windowsShare(f), windowsShare(f + ".lockbit")}
		}, core.SeverityCritical},
	} {
		t.Run(name, func(t *testing.T) {
			module, got := shareModule(t, nil)
			for n := range 40 {
				for _, event := range c.event(n, fmt.Sprintf("plans/%d%s", n, officeKinds[n%len(officeKinds)])) {
					if event.Summary != "" && name == "old Samba, other order" {
						delete(event.Details, "syslog_app")
					}
					if err := module.HandleEvent(event); err != nil {
						t.Fatal(err)
					}
				}
			}
			alerts := got.all()
			if len(alerts) != 1 {
				t.Fatalf("%d alerts", len(alerts))
			}
			a := alerts[0]
			if a.Type != "share_encryption" || a.Severity != c.want || !a.ObservationOnly || !strings.Contains(a.Description, "user anna at 10.0.0.5") {
				t.Fatalf("%s %s, only observed %v: %s", a.Type, a.Severity, a.ObservationOnly, a.Description)
			}
		})
	}
}

func TestOrdinaryWorkOnAShare(t *testing.T) {
	const who = "anna|10.0.0.5|"
	file := func(n int) string { return fmt.Sprintf("plans/%d%s", n, officeKinds[n%len(officeKinds)]) }
	for name, lines := range map[string]func(n int) []string{
		"copies a folder": func(n int) []string { return []string{who + "openat|ok|w|" + file(n), who + "pwrite|ok|" + file(n)} },
		"opens files":     func(n int) []string { return []string{who + "openat|ok|r|" + file(n) + ".k7x2q"} },
		"is refused": func(n int) []string {
			return []string{who + "renameat|fail (Permission denied)|" + file(n) + "|" + file(n) + ".k7x2q"}
		},
		"deletes a folder": func(n int) []string { return []string{who + "unlinkat|ok|" + file(n)} },
		"moves a folder":   func(n int) []string { return []string{who + "renameat|ok|" + file(n) + "|old/" + file(n)} },
		"Office saves": func(n int) []string {
			return []string{who + "renameat|ok|" + file(n) + "|plans/~WRL1.tmp", who + "renameat|ok|plans/A1B2C3D4|" + file(n), who + "unlinkat|ok|plans/~WRL1.tmp"}
		},
		"a sync tool":   func(n int) []string { return []string{who + "renameat|ok|" + file(n) + ".part|" + file(n)} },
		"makes backups": func(n int) []string { return []string{who + "renameat|ok|" + file(n) + "|" + file(n) + ".bak"} },
		"converts documents": func(n int) []string {
			return []string{who + "pwrite|ok|" + file(n) + ".pdf", who + "unlinkat|ok|" + file(n)}
		},
		"gives numbers": func(n int) []string { return []string{who + "renameat|ok|" + file(n) + "|" + file(n) + ".2026-12-31"} },
		"compresses": func(n int) []string {
			return []string{who + "pwrite|ok|" + file(n) + ".gz", who + "unlinkat|ok|" + file(n)}
		},
		"many people, one file each": func(n int) []string {
			return []string{fmt.Sprintf("u%d|10.0.1.%d|renameat|ok|%s|%s.k7x2q", n, n, file(n), file(n))}
		},
		"broken lines": func(n int) []string {
			return []string{"", "|", "||||", who, who + "renameat", who + "renameat|ok", who + "renameat|ok|x", who + "renameat|ok||", strings.Repeat("|ok", 3000) + file(n)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			module, got := shareModule(t, nil)
			for n := range 60 {
				for _, line := range lines(n) {
					if err := module.HandleEvent(samba(line)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if a := got.all(); len(a) != 0 {
				t.Fatalf("alert: %s", a[0].Description)
			}
		})
	}
}

func TestShareClientSettings(t *testing.T) {
	attack := func(module *Interceptor) {
		for n := range 20 {
			_ = module.HandleEvent(windowsShare(fmt.Sprintf("%d.docx", n)))
			_ = module.HandleEvent(windowsShare(fmt.Sprintf("%d.docx.lockbit", n)))
		}
	}
	module, got := shareModule(t, map[string]any{"share_clients_allowed": []any{"10.0.0.0/28"}})
	attack(module)
	if s := module.shares.snapshot(); len(got.all()) != 0 || s.Allowed != 40 || s.Clients != 1 {
		t.Fatalf("an allowed client: %d alerts, %+v", len(got.all()), s)
	}
	module, got = shareModule(t, map[string]any{"block_share_clients": true})
	attack(module)
	if a := got.all(); len(a) != 1 || a[0].ObservationOnly || a[0].Metadata["source_ip"] != "10.0.0.5" {
		t.Fatalf("with the choice to block: %+v", a)
	}
	for range 20 { // a line from the network can be written by anybody
		_ = module.HandleEvent(samba("bob|10.0.0.9|renameat|ok|a.docx|a.docx.lockbit"))
	}
	for n := range 5 {
		_ = module.HandleEvent(samba(fmt.Sprintf("bob|10.0.0.9|renameat|ok|%d.docx|%d.docx.lockbit", n, n)))
	}
	if a := got.all(); len(a) != 2 || !a[1].ObservationOnly {
		t.Fatalf("a syslog line may block: %+v", a)
	}
	for _, bad := range []map[string]any{
		{"share_clients_allowed": []any{"fileserver"}}, {"share_clients_allowed": "10.0.0.5"}, {"share_clients_allowed": []any{"0.0.0.0/0"}}, {"block_share_clients": 1},
	} {
		if _, err := newShareWatch(bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

// The content proves it, and the log of the file server says who it was.
func TestLostFilesAreTiedToTheClient(t *testing.T) {
	module, got := shareModule(t, nil)
	names := []string{}
	for n := range 12 {
		name := fmt.Sprintf("%d.docx", n)
		names = append(names, name)
		_ = module.HandleEvent(samba("anna|10.0.0.5|pwrite|ok|plans/" + name))
		_ = module.HandleEvent(samba("bob|10.0.0.6|pwrite|ok|plans/other" + name))
	}
	module.reportDocuments(docFinding{severity: core.SeverityCritical, kind: "mass_encryption", title: "t", text: "x.", names: names, run: &core.ProcessRun{PID: 5, Name: "smbd"}})
	module.reportDocuments(docFinding{severity: core.SeverityCritical, kind: "mass_encryption", title: "t", text: "y.", names: names, run: &core.ProcessRun{PID: 5, Name: "locker"}})
	for end := time.Now().Add(5 * time.Second); len(got.all()) < 2 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	for _, a := range got.all() {
		if named := strings.Contains(a.Description, "user anna at 10.0.0.5"); named != (a.Metadata["process_name"] == "smbd") {
			t.Fatalf("%v: %s", a.Metadata["process_name"], a.Description)
		}
	}
	if len(got.all()) != 2 {
		t.Fatalf("%d alerts", len(got.all()))
	}
	for _, name := range names { // the same attack, seen in the log
		_ = module.HandleEvent(samba("anna|10.0.0.5|renameat|ok|plans/" + name + "|plans/" + name + ".lockbit"))
	}
	if len(got.all()) != 2 {
		t.Fatalf("one attack gave two alerts: %s", got.all()[2].Description)
	}
}
