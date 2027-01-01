package datapoisoning

import (
	"github.com/1sec-project/1sec/internal/core"
	"testing"
)

func TestLegacyPickleBuiltinReferencesAreDetected(t *testing.T) {
	for _, function := range []string{"eval", "exec", "system"} {
		e := core.NewSecurityEvent("test", "model_download", core.SeverityInfo, "")
		e.Details = map[string]any{"artifact_preview": "c__builtin__\n" + function + "\n"}
		if detectSuspiciousModelPayload(e) == "" {
			t.Fatal(function)
		}
		cp := makeCapturingPipeline()
		g := startedModuleWithPipeline(t, cp)
		e = core.NewSecurityEvent("test", "model_download", core.SeverityInfo, "")
		e.RawData = []byte("c__builtin__\n" + function + "\n")
		_ = g.HandleEvent(e)
		_ = g.Stop()
		if !cp.hasAlertType("model_pickle_rce") {
			t.Fatal(function)
		}
	}
	e := core.NewSecurityEvent("test", "model_download", core.SeverityInfo, "")
	e.Details = map[string]any{"artifact_preview": "ordinary model metadata", "content": "How __reduce__ and yaml.unsafe_load can be misused"}
	if detectSuspiciousModelPayload(e) != "" {
		t.Fatal("benign content flagged")
	}
}
