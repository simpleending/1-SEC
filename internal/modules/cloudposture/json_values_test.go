package cloudposture

import (
	"encoding/json"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestPlainJSONTrueIsRead(t *testing.T) {
	for details, want := range map[string]bool{
		`{"namespace":"a","resource":"p","privileged":true}`:    true,
		`{"namespace":"a","resource":"p","privileged":"true"}`:  true,
		`{"namespace":"a","resource":"p","privileged":false}`:   false,
		`{"namespace":"a","resource":"p","privileged":"false"}`: false,
	} {
		cp := makeCapturingPipeline()
		m := startedModuleWithPipeline(t, cp)
		e := core.NewSecurityEvent("test", "k8s_admission", core.SeverityInfo, "admission")
		if err := json.Unmarshal([]byte(details), &e.Details); err != nil {
			t.Fatal(err)
		}
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if got := cp.hasAlertType("k8s_privileged_container"); got != want {
			t.Errorf("%s: alert %v", details, got)
		}
		m.Stop()
	}
}
