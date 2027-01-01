package aiengine

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The name can stand only in the event, while the text of the alert repeats it.
func TestNamesOfTheEventAreReplacedToo(t *testing.T) {
	e := core.NewSecurityEvent("collector", "k8s_rbac_change", core.SeverityMedium, "x")
	e.Details["user"], e.Details["hostname"] = "lbrandt", "till-7"
	names := alertNames(core.NewAlert(e, "Role changed", "Changed by lbrandt on till-7"))
	if names["lbrandt"] != "USER" || names["till-7"] != "HOST" {
		t.Errorf("%v", names)
	}
}
