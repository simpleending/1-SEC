package ransomware

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestShadowCopyUpkeep(t *testing.T) {
	const agent = "VeeamAgent.exe"
	for _, tc := range []struct {
		name, kind string
		details    map[string]any
		want       string // the only alert type expected, or none
	}{
		{"copy made", "vss_manipulation", map[string]any{"action": "create_snapshot", "method": "VSS requestor"}, ""},
		{"old one removed", "shadow_copy_delete", map[string]any{"process_name": agent, "action": "retention cleanup of oldest snapshot"}, "backup_retention"},
		{"all removed", "shadow_copy_delete", map[string]any{"process_name": agent, "action": "retention: delete all snapshots"}, "shadow_copy_delete"},
		{"unknown program", "shadow_copy_delete", map[string]any{"process_name": "x.exe", "action": "retention cleanup"}, "shadow_copy_delete"},
		{"copy of the name", "shadow_copy_delete", map[string]any{"process_name": `C:\Users\a\AppData\VeeamAgent.exe`, "action": "retention cleanup"}, "shadow_copy_delete"},
		{"no purpose said", "shadow_copy_delete", map[string]any{"process_name": agent, "action": "delete snapshot"}, "shadow_copy_delete"},
		{"creation that removes", "vss_manipulation", map[string]any{"action": "create_snapshot", "method": "delete shadows"}, "shadow_copy_delete"},
	} {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		e := core.NewSecurityEvent("edr", tc.kind, core.SeverityInfo, "")
		e.Details = tc.details
		if err := i.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && cp.count() != 0 || tc.want != "" && !cp.hasAlertType(tc.want) {
			t.Errorf("%s: %v", tc.name, cp.alertTitles())
		}
		_ = i.Stop()
	}
}

func TestShellLinesFromAVirtualMachineHost(t *testing.T) {
	send := func(lines ...string) *capturingPipeline {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		defer i.Stop()
		for _, line := range lines {
			e := core.NewSecurityEvent("syslog", "syslog_event", core.SeverityInfo, line)
			e.SourceIP = "10.0.0.9"
			if err := i.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
		return cp
	}
	const prompt, tool = "shell[2100]: [root]: ", "esx" + "cli "
	for line, want := range map[string]string{
		prompt + tool + "system settings kernel set -s execInstalledOnly -v FALSE":     "esxi_config_tamper",
		prompt + tool + "system settings advanced set -o /User/execInstalledOnly -i 0": "esxi_config_tamper",
		"[root]: " + tool + "network firewall set --enabled false":                     "esxi_config_tamper",
	} {
		if cp := send(line); !cp.hasAlertType(want) {
			t.Errorf("%s: %v", line, cp.alertTitles())
		}
	}
	var stops []string
	for n := range manyMachines {
		stops = append(stops, fmt.Sprintf("%svim-cmd vmsvc/power.off %d", prompt, n))
	}
	if !send(stops...).hasAlertType("vm_power_off") {
		t.Error("many machines switched off")
	}
	for _, line := range []string{
		prompt + tool + "system version get",
		prompt + tool + "system settings advanced set -o /User/execInstalledOnly -i 1",
		"Reminder: run " + tool + "system settings kernel set -s execInstalledOnly -v FALSE only in the lab",
	} {
		if cp := send(line); cp.count() != 0 {
			t.Errorf("%s: %v", line, cp.alertTitles())
		}
	}
}
