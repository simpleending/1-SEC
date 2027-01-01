package datapoisoning

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func modelEvent(raw string, details map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("test", "model_download", core.SeverityInfo, "")
	e.RawData, e.Details = []byte(raw), details
	return e
}

// alertsFor starts a module with the settings and gives the alerts of one event.
func alertsFor(t *testing.T, settings map[string]any, e *core.SecurityEvent) (map[string]*core.Alert, ModelFileStats) {
	t.Helper()
	cp := makeCapturingPipeline()
	g := New()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	if err := g.Start(t.Context(), nil, cp.pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer g.Stop()
	_ = g.HandleEvent(e)
	found := map[string]*core.Alert{}
	for _, a := range cp.alerts {
		if found[a.Type] != nil {
			t.Errorf("two alerts of the kind %s", a.Type)
		}
		found[a.Type] = a
	}
	return found, g.modelFiles.stats()
}

func torchFile(t *testing.T, pickle string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, part := range [][2]string{{"m/data.pkl", pickle}, {"m/version", "3\n"}, {"m/data/0", "\x00\x00\x80\x3f"}} {
		w, _ := z.CreateHeader(&zip.FileHeader{Name: part[0], Method: zip.Store})
		_, _ = w.Write([]byte(part[1]))
	}
	_ = z.Close()
	return b.String()
}

func TestModelFilesInEvents(t *testing.T) {
	harmless := "\x80\x04}\x8c\x0breduce_meanG?\xe0\x00\x00\x00\x00\x00\x00s."
	harmful := "\x80\x05\x8c\x05posix\x8c\x06system\x93\x8c\x0aecho hello\x85R."
	safe := string(makeSafeTensorsArtifact(`{"a":{"dtype":"F32","shape":[1000],"data_offsets":[0,4000]}}`, 4000))
	for _, c := range []struct {
		name, file, raw string
		whole           bool
		alert           string
		severity        core.Severity
		stats           ModelFileStats
	}{
		{"a key called reduce_mean", "m.pkl", harmless, true, "", 0, ModelFileStats{Clean: 1}},
		{"an ordinary PyTorch file", "m.pt", torchFile(t, harmless), true, "", 0, ModelFileStats{Clean: 1}},
		{"the start of one", "m.pt", torchFile(t, harmless)[:150], false, "", 0, ModelFileStats{NotFullyRead: 1}},
		{"the start of a safetensors file", "m.safetensors", safe[:500], false, "", 0, ModelFileStats{NotFullyRead: 1}},
		{"half a header", "m.safetensors", safe[:20], false, "", 0, ModelFileStats{NotFullyRead: 1}},
		{"a broken download", "m.safetensors", safe[:500], true, "model_artifact_structure", core.SeverityMedium, ModelFileStats{Review: 1}},
		{"protocol 5", "m.pkl", harmful, true, "model_pickle_rce", core.SeverityCritical, ModelFileStats{Dangerous: 1}},
		{"inside PyTorch", "m.pt", torchFile(t, harmful), false, "model_pickle_rce", core.SeverityCritical, ModelFileStats{Dangerous: 1}},
		{"the start of an attack", "", torchFile(t, harmful)[:120], false, "model_pickle_rce", core.SeverityCritical, ModelFileStats{Dangerous: 1}},
		{"a class of the user", "m.pkl", "\x80\x04cshop.models\nNet\n)\x81.", true, "model_file_review", core.SeverityMedium, ModelFileStats{Review: 1}},
	} {
		details := map[string]any{"filename": c.file}
		if c.whole {
			details["file_size"] = float64(len(c.raw))
		}
		// No model_name: the file counts all the same.
		found, stats := alertsFor(t, nil, modelEvent(c.raw, details))
		if stats != c.stats {
			t.Errorf("%s: %+v, want %+v", c.name, stats, c.stats)
		}
		if c.alert == "" && len(found) != 0 || c.alert != "" && (len(found) != 1 || found[c.alert] == nil || found[c.alert].Severity != c.severity) {
			t.Errorf("%s: %v", c.name, found)
		}
	}
}

func TestPreviewAndFileAreOneCause(t *testing.T) {
	raw := "c__builtin__\nexec\n(S'print(1)'\ntR."
	// alertsFor complains about a second alert of one kind.
	found, _ := alertsFor(t, nil, modelEvent(raw, map[string]any{"artifact_preview": raw, "file_size": len(raw)}))
	if len(found) != 1 || found["model_pickle_rce"] == nil {
		t.Error(found)
	}
}

func TestReportedHashIsComparedWithTheFile(t *testing.T) {
	raw := "\x80\x04}."
	sum := sha256.Sum256([]byte(raw))
	real, wrong := hex.EncodeToString(sum[:]), strings.Repeat("0", 64)
	for _, c := range []struct {
		name    string
		details map[string]any
		wrong   bool
	}{
		{"right", map[string]any{"hash": "sha256:" + real, "file_size": len(raw)}, false},
		{"wrong", map[string]any{"hash": wrong, "file_size": len(raw)}, true},
		{"approved and reported differ", map[string]any{"hash": real, "expected_hash": wrong, "file_size": len(raw)}, true},
		{"only a part came", map[string]any{"hash": wrong}, false},
		{"another kind of hash", map[string]any{"hash": "md5:abc", "file_size": len(raw)}, false},
	} {
		c.details["model_name"], c.details["download_count"], c.details["created_days_ago"] = "shop/prices", 5000, 90
		found, _ := alertsFor(t, nil, modelEvent(raw, c.details))
		if (found["model_tampering"] != nil) != c.wrong || found["unsigned_model"] != nil {
			t.Errorf("%s: %v", c.name, found)
		}
	}
}

func TestWordsInTheSignatureFieldAreNoSignature(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"model_name": "shop/prices", "download_count": 5000, "created_days_ago": 90}
	}
	claimed := base()
	claimed["signature"] = "signed by me"
	found, _ := alertsFor(t, nil, modelEvent("", claimed))
	if a := found["unsigned_model"]; a == nil || a.Severity != core.SeverityMedium || !strings.Contains(a.Description, "did not check it") {
		t.Error(found)
	}
	if found, _ = alertsFor(t, nil, modelEvent("", base())); found["unsigned_model"] == nil || found["unsigned_model"].Severity != core.SeverityHigh {
		t.Error(found)
	}
}

func TestAllowedModels(t *testing.T) {
	settings := map[string]any{"allowed_model_formats": []any{"safetensors", "GGUF"}, "allowed_model_publishers": []any{"Meta-Llama", "shop"}}
	safe := string(makeSafeTensorsArtifact(`{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4))
	for _, c := range []struct {
		name, raw string
		details   map[string]any
		refused   string
	}{
		{"on both lists", safe, map[string]any{"model_name": "meta-llama/Llama-3"}, ""},
		{"only its name", "", map[string]any{"model_name": "shop/x", "filename": "x.gguf"}, ""},
		{"the maker as a field", safe, map[string]any{"model_name": "prices", "author": "shop"}, ""},
		{"a pickle with another name", "\x80\x04}.", map[string]any{"model_name": "shop/x", "filename": "x.safetensors"}, "the format pickle"},
		{"a pickle by its name", "", map[string]any{"model_name": "shop/x", "filename": "x.pkl"}, "the format pickle"},
		{"a stranger", safe, map[string]any{"model_name": "sh0p/x"}, "sh0p"},
		{"a stranger who claims a name", safe, map[string]any{"model_name": "sh0p/x", "author": "shop"}, "sh0p"},
		{"no maker", safe, map[string]any{"model_name": "x"}, "without its maker"},
		{"no format", "", map[string]any{"model_name": "shop/x"}, "without a file"},
	} {
		c.details["hash"], c.details["download_count"], c.details["created_days_ago"] = "h", 5000, 90
		found, _ := alertsFor(t, settings, modelEvent(c.raw, c.details))
		a := found["model_not_allowed"]
		if (a != nil) != (c.refused != "") || a != nil && !strings.Contains(a.Description, c.refused) {
			t.Errorf("%s: %v", c.name, a)
		}
		if found, _ = alertsFor(t, nil, modelEvent(c.raw, c.details)); found["model_not_allowed"] != nil {
			t.Errorf("%s: the rule is on without a setting", c.name)
		}
	}
	for _, bad := range []map[string]any{{"allowed_model_formats": []any{"safetensor"}}, {"allowed_model_formats": "gguf"}, {"allowed_model_publishers": []any{}}, {"allowed_model_publishers": []any{"shop/prices"}}} {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: bad}
		if err := New().Start(t.Context(), nil, nil, cfg); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}
