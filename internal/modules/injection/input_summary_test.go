package injection

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestInputEvidenceForm(t *testing.T) {
	e := core.NewSecurityEvent("reports", "http_request", core.SeverityInfo, "summary")
	if _, s := selectedFields(e); s != core.InputMissing {
		t.Fatal(s)
	}
	e.Details["form_data"] = "calendar"
	e.Details["body_truncated"] = true
	if f, s := selectedFields(e); s != core.InputTruncated || f["form_data"] != "calendar" {
		t.Fatal("available fields were lost")
	}
}
