package ransomware

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestRenameUsesTheNewName(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"/srv/report.docx", "/srv/report.docx.lockbit", true},
		{"/srv/report.docx.lockbit", "/srv/report.docx", false}, // a repair
		{"/srv/report.docx", "/srv/report-final.docx", false},
	} {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		e := core.NewSecurityEvent("test", "file_renamed", core.SeverityInfo, "rename")
		e.Details["path"], e.Details["new_path"], e.Details["process_name"] = c.from, c.to, "x"
		if err := i.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if got := cp.hasAlertType("ransomware_extension"); got != c.want {
			t.Errorf("%s to %s: alert %v", c.from, c.to, got)
		}
		i.Stop()
	}
}
