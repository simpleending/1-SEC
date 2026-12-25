package ransomware

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The collectors and the process sensor send process_start and process_exec.
func TestRecoveryCommandsFromCollectedProcessEvents(t *testing.T) {
	for _, eventType := range []string{"process_start", "process_exec", "process_execution"} {
		for line, want := range map[string]string{
			`vssadmin delete shadows /all /quiet`:                      "shadow_copy_delete",
			`"C:\Windows\System32\vssadmin.exe"  Delete Shadows /All`:  "shadow_copy_delete",
			`wbadmin.exe delete catalog -quiet`:                        "backup_destruction",
			`dd if=/dev/zero of=/dev/nvme0n1 bs=1M`:                    "wiper_activity",
			`dd if=/dev/zero of=/swapfile bs=1M count=1024`:            "",
			`dd if=/dev/zero of=/dev/vg0/root bs=1M`:                   "wiper_activity",
			`dd if=/dev/urandom of=//dev/sda`:                          "wiper_activity",
			`dd if=/dev/zero of=/dev/null count=1`:                     "",
			`dd if=/dev/zero of=/dev/shm/file count=1`:                 "",
			`vssadmin list shadows`:                                    "",
			`C:\Program Files\App\app.exe --note "delete old shadows"`: "",
		} {
			cp := makeCapturingPipeline()
			i := startedModuleWithPipeline(t, cp)
			ev := core.NewSecurityEvent("collector:sysmon", eventType, core.SeverityInfo, "process")
			ev.Details["process_name"] = "tool"
			ev.Details["command_line"] = line + " token=S3cretValue"
			i.HandleEvent(ev)
			cp.mu.Lock()
			for _, a := range cp.alerts {
				if eventType != "process_execution" && strings.Contains(strings.ToLower(a.Description), "s3cretvalue") {
					t.Errorf("%s: alert repeats the command line: %s", eventType, a.Description)
				}
			}
			count := len(cp.alerts)
			cp.mu.Unlock()
			if want == "" && count != 0 {
				t.Errorf("%s %q raised %d alerts", eventType, line, count)
			}
			if want != "" && !cp.hasAlertType(want) {
				t.Errorf("%s %q did not raise %s", eventType, line, want)
			}
		}
	}
	subscribed := " " + strings.Join(New().EventTypes(), " ") + " "
	if !strings.Contains(subscribed, " process_start ") || !strings.Contains(subscribed, " process_exec ") {
		t.Error("module is not subscribed to collected process events")
	}
}

// The process sensor shares only the matched words, never the command line.
func TestMatchedCommandReachesTheSameRule(t *testing.T) {
	for line, want := range map[string]string{
		`"C:\Windows\System32\vssadmin.exe" delete shadows /all --token S3cret`: "shadow_copy_delete",
		`wbadmin.exe delete catalog -quiet`:                                     "backup_destruction",
		`dd if=/dev/zero of=/dev/nvme0n1 bs=1M`:                                 "wiper_activity",
		`net stop veeam`:                                                        "service_stop",
	} {
		matched := MatchedCommand(line)
		if matched == "" || strings.Contains(matched, "S3cret") {
			t.Fatalf("%q gave %q", line, matched)
		}
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		ev := core.NewSecurityEvent("process_poll", "process_start", core.SeverityInfo, "process")
		ev.Details["process_name"], ev.Details["matched_command"] = "tool", matched
		i.HandleEvent(ev)
		if !cp.hasAlertType(want) {
			t.Errorf("%q did not raise %s", matched, want)
		}
	}
	if got := MatchedCommand(`dd if=/dev/zero of=/swapfile; echo S3cret`); got != "" {
		t.Errorf("swap file gave %q", got)
	}
}

func TestOrdinaryCommandsAreNotDiskWipes(t *testing.T) {
	for line, want := range map[string]string{
		`"C:\LLVM\bin\clang-format.exe" C:\src\main.cpp`:  "",
		`dotnet format C:\repo\app.sln`:                   "",
		`dotnet format C:`:                                "",
		`shred -u /tmp/export.key`:                        "",
		`openssl enc -aes-256-cbc -in db.sql -out db.enc`: "",
		`dd if=/dev/zero of=/dev/shm/test bs=1M count=1`:  "",
		`git add if=/dev/zero of=/dev/sda`:                "",
		`format.com C: /q`:                                "format c:",
		`cmd /c format D: /y`:                             "format d:",
		`shred -vfz /dev/sda`:                             "shred -u /dev/disk",
		`find / -name *.bak -exec shred -u {} +`:          "shred -u /dev/disk",
		`dd if=/dev/zero of=/dev/shm/../sda`:              "dd if=/dev/zero of=/dev/disk",
		`dd of=/dev/sda bs=1M if=/dev/zero`:               "dd if=/dev/zero of=/dev/disk",
		`iptables -F`:                                     "iptables -f",
		`find / -name *.vmdk`:                             "find / -name *.vmdk",
	} {
		if got := MatchedCommand(line); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}
