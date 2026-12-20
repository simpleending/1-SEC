package deepfake

import (
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
	"strings"
	"testing"
)

func TestOfflineEvidenceSilentWindowIsUnknown(t *testing.T) {
	pipe := core.NewAlertPipeline(zerolog.Nop(), 10)
	s := startedShield(t, pipe)
	defer s.Stop()
	e := core.NewSecurityEvent("collector", "voice_call", core.SeverityInfo, "meeting")
	e.RawData = pcmWAVE(make([]byte, 48000))
	e.Details["caller_id"] = "fixture-caller"
	e.Details["claimed_identity"] = "fixture-identity"
	if err := s.HandleEvent(e); err != nil {
		t.Fatal(err)
	}
	alerts := pipe.GetAlerts(core.SeverityInfo, 10)
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts", len(alerts))
	}
	a := alerts[0]
	if !a.ObservationOnly || a.Type != "audio_analysis_unavailable" || a.Severity != core.SeverityInfo || !strings.Contains(a.Description, "32000") || !strings.Contains(a.Description, "truncated: true") || strings.Contains(a.Description, "fixture-") || e.ObservationOnly {
		t.Fatalf("invalid coverage evidence: %+v", a)
	}
	for _, kind := range []string{"audio_analysis_unavailable", "deepfake_audio", "audio_deepfake"} {
		steps := strings.Join(getDeepfakeMitigations(kind), " ")
		if !strings.Contains(steps, "known directory") || strings.Contains(steps, "voice biometric") {
			t.Fatalf("missing independent verification for %s", kind)
		}
	}
}
