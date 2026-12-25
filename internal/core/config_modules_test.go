package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestModuleSettingsWithoutEnabledKeepTheModuleOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	body := `modules:
  network_guardian:
    settings: {max_requests_per_minute: 9}
  auth_fortress: {enabled: false, settings: {a: 1}}
  ai_containment:
  iot_shield: {enabled: true}
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, loose := range []bool{false, true} {
		cfg, err := LoadConfigWithOptions(path, LoadConfigOptions{AllowUnknownFields: loose})
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]bool{"network_guardian": true, "auth_fortress": false, "ai_containment": true, "iot_shield": true, "ransomware": true} {
			if cfg.IsModuleEnabled(name) != want {
				t.Errorf("%s enabled = %v, want %v", name, !want, want)
			}
		}
		if cfg.GetModuleSettings("network_guardian")["max_requests_per_minute"] != 9 {
			t.Error("settings lost")
		}
	}
}
