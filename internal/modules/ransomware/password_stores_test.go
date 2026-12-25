package ransomware

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// feed sends one event and returns the loudest severity it caused, or -1.
func feed(i *Interceptor, cp *capturingPipeline, kind, source string, details map[string]any) core.Severity {
	before := cp.count()
	e := core.NewSecurityEvent("sensor", kind, core.SeverityInfo, "")
	e.SourceIP = source
	e.Details = details
	_ = i.HandleEvent(e)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	loudest := core.Severity(-1)
	for _, a := range cp.alerts[before:] {
		loudest = max(loudest, a.Severity)
	}
	return loudest
}

func TestStrangeProgramReadsSavedPasswords(t *testing.T) {
	cp := makeCapturingPipeline()
	i := startedModuleWithPipeline(t, cp)
	defer i.Stop()

	got := feed(i, cp, "credential_access", "", map[string]any{"hostname": "dev-3", "process_name": "updater", "path": "/home/ola/.mozilla/firefox/abc.default/logins.json"})
	if got != core.SeverityHigh {
		t.Errorf("first store: %v", got)
	}
	got = feed(i, cp, "credential_access", "", map[string]any{"hostname": "dev-3", "process_name": "updater", "path": "/home/ola/.local/share/keyrings/login.keyring"})
	if got != core.SeverityCritical {
		t.Errorf("second kind of store: %v", got)
	}
	got = feed(i, cp, "upload", "", map[string]any{"hostname": "dev-3", "process_name": "firefox", "executable_path": "/usr/lib/firefox/firefox", "destination": "203.0.113.4", "bytes": 9000})
	if got >= core.SeverityMedium || cp.hasAlertType("stolen_passwords_sent") {
		t.Errorf("the person goes on browsing: %v", got)
	}
	got = feed(i, cp, "upload", "", map[string]any{"hostname": "dev-3", "process_name": "wget", "destination": "https://drop.example.org/in", "bytes": 120000})
	if got != core.SeverityCritical || !cp.hasAlertType("stolen_passwords_sent") {
		t.Errorf("upload afterwards: %v %v", got, cp.alertTitles())
	}

	if got := feed(i, cp, "credential_access", "", map[string]any{"hostname": "dev-4", "process_name": "base64", "executable_path": "/usr/bin/base64", "path": "/home/ola/.config/chromium/Default/Login Data"}); got != core.SeverityHigh {
		t.Errorf("a system tool that copies the file: %v", got)
	}

	// A program that only takes the browser's name, in a folder anybody writes to.
	got = feed(i, cp, "credential_access", "", map[string]any{"hostname": "pc-9", "process_name": "chrome.exe",
		"executable_path": `C:\Users\ola\AppData\Local\Temp\chrome.exe`, "path": `C:\Users\ola\AppData\Local\Microsoft\Edge\User Data\Default\Login Data`})
	if got != core.SeverityHigh {
		t.Errorf("false browser name: %v", got)
	}
}

func TestOwnersOfPasswordStoresStayQuiet(t *testing.T) {
	for _, d := range []map[string]any{
		{"process_name": "chrome.exe", "executable_path": `C:\Users\ola\AppData\Local\Google\Chrome\Application\chrome.exe`, "path": `C:\Users\ola\AppData\Local\Google\Chrome\User Data\Default\Login Data`},
		{"process_name": "firefox", "path": "/home/ola/.config/google-chrome/Default/Login Data"}, // import
		{"process_name": "Google Chrome", "target": "keychain"},
		{"process_name": "launcher.exe", "path": `C:\Users\ola\AppData\Local\SomeGame\User Data\Local State`}, // its own data
		{"process_name": "securityd", "executable_path": "/usr/libexec/securityd", "path": "/Users/ola/Library/Keychains/login.keychain-db"},
		{"process_name": "MsMpEng.exe", "executable_path": `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe`, "target": "browser_passwords"},
	} {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		d["hostname"] = "pc-1"
		if got := feed(i, cp, "credential_access", "", d); got >= core.SeverityMedium {
			t.Errorf("%v: %v", d, got)
		}
		_ = i.Stop()
	}
	cp := makeCapturingPipeline()
	i := startedModuleWithPipeline(t, cp)
	defer i.Stop()
	got := feed(i, cp, "credential_access", "", map[string]any{"hostname": "pc-2", "process_name": "backup-agent.exe",
		"executable_path": `C:\Program Files\Vendor\backup-agent.exe`, "path": `C:\Users\ola\AppData\Roaming\Mozilla\Firefox\Profiles\x\key4.db`})
	if got != core.SeverityLow {
		t.Errorf("installed program: %v", got)
	}
	if got := feed(i, cp, "credential_access", "", map[string]any{"hostname": "pc-3", "process_name": "chrome.exe", "target": "browser_passwords"}); got != core.SeverityLow {
		t.Errorf("a browser that is only a name is told quietly: %v", got)
	}
	got = feed(i, cp, "upload", "", map[string]any{"hostname": "pc-2", "destination": "203.0.113.9", "bytes": 5000})
	if cp.hasAlertType("stolen_passwords_sent") {
		t.Errorf("upload after a backup: %v", got)
	}
}

func TestAntivirusLooksAtSignInService(t *testing.T) {
	defender := `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.9-0\MsMpEng.exe`
	for _, tc := range []struct {
		name string
		d    map[string]any
		want core.Severity
	}{
		{"scan", map[string]any{"process_name": "MsMpEng.exe", "path": defender, "target": "lsass.exe", "action": "query_limited_information"}, core.SeverityLow},
		{"mask", map[string]any{"executable_path": defender, "target": `C:\Windows\System32\lsass.exe`, "granted_access": "0x1000", "technique": "lsass_access"}, core.SeverityLow},
		{"reads memory", map[string]any{"path": defender, "target": "lsass.exe", "granted_access": "0x1010"}, core.SeverityCritical},
		{"no right named", map[string]any{"path": defender, "target": "lsass.exe"}, core.SeverityCritical},
		{"copy elsewhere", map[string]any{"process_name": "MsMpEng.exe", "path": `C:\Users\Public\MsMpEng.exe`, "target": "lsass.exe", "action": "query_limited_information"}, core.SeverityCritical},
		{"folder trick", map[string]any{"path": `C:\ProgramData\Microsoft\Windows Defender\Platform\..\..\..\x\MsMpEng.exe`, "target": "lsass.exe", "action": "query_limited_information"}, core.SeverityCritical},
		{"dump", map[string]any{"path": defender, "target": "lsass.exe", "action": "query_limited_information", "technique": "lsass_dump"}, core.SeverityCritical},
	} {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		if got := feed(i, cp, "credential_access", "", tc.d); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
		_ = i.Stop()
	}
}

func TestLogRotationIsNotEncryption(t *testing.T) {
	send := func(process, from, to string) core.Severity {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		defer i.Stop()
		loudest := core.Severity(-1)
		for n := range 12 {
			loudest = max(loudest, feed(i, cp, "file_renamed", "", map[string]any{"hostname": "app-2", "process_name": process,
				"path": fmt.Sprintf(from, n), "new_path": fmt.Sprintf(to, n), "entropy": 7.92}))
		}
		return loudest
	}
	if got := send("/usr/sbin/logrotate", "/var/log/mail/mail.log.%d", "/var/log/mail/old/mail-%d.log.xz"); got >= core.SeverityMedium {
		t.Errorf("rotation: %v", got)
	}
	if got := send("logrotate", "/var/log/mail/mail.log.%d", "/var/log/mail/mail.log.%d.q7x"); got < core.SeverityMedium {
		t.Errorf("unknown ending under /var/log: %v", got)
	}
	if got := send("kworkerd", "/var/log/mail/mail.log.%d", "/var/log/mail/mail.log.%d.gz"); got < core.SeverityMedium {
		t.Errorf("unknown program: %v", got)
	}
	if got := send("gzip", "/srv/share/report-%d.xlsx", "/srv/share/report-%d.xlsx.gz"); got < core.SeverityMedium {
		t.Errorf("outside /var/log: %v", got)
	}
}
