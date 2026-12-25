package deepfake

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// No bus, receiver, policy or responder. Only retrieve the in-memory notice.
func TestVideoNoticesRemainVisibleAndObservationOnly(t *testing.T) {
	for _, heuristic := range []bool{false, true} {
		for _, parentObservation := range []bool{false, true} {
			t.Run(fmt.Sprintf("heuristic-%t-observation-parent-%t", heuristic, parentObservation), func(t *testing.T) {
				pipe := core.NewAlertPipeline(zerolog.Nop(), 4)
				shield := startedShield(t, pipe)
				e := core.NewSecurityEvent("fictional-frames", "video_analysis", core.SeverityInfo, "abstract drawing")
				e.ObservationOnly = parentObservation
				parentID := e.ID
				kind, level, wording := "video_analysis_unavailable", core.SeverityInfo, "Authenticity was not assessed"
				if heuristic {
					// Three abstract gray ramps; no photographs, faces or personal media.
					var values []any
					for step := 0; step < 3; step++ {
						frame := image.NewGray(image.Rect(0, 0, 64, 64))
						for n := range frame.Pix {
							frame.Pix[n] = byte(32 + (n % 32) + 6*step)
						}
						var out bytes.Buffer
						if err := png.Encode(&out, frame); err != nil {
							t.Fatal(err)
						}
						values = append(values, out.Bytes())
					}
					e.Details["frames"] = values
					kind, level, wording = "deepfake_video", core.SeverityMedium, "uncalibrated score:"
				}
				if err := shield.HandleEvent(e); err != nil {
					t.Fatal(err)
				}
				alerts := pipe.GetAlerts(core.SeverityInfo, 4)
				if len(alerts) != 1 {
					t.Fatalf("expected one visible notice; got %d", len(alerts))
				}
				got := alerts[0]
				if got.Type != kind || got.Severity != level || !got.ObservationOnly || !strings.Contains(got.Description, wording) {
					t.Fatalf("notice kind, severity, evidence or advisory flag changed: %s", got.Type)
				}
				if got.ID == "" || len(got.EventIDs) != 1 || got.EventIDs[0] == "" || got.EventIDs[0] == parentID || got.Metadata["parent_event_id"] != parentID {
					t.Fatal("immediate origin or derived event lost")
				}
				if e.ID != parentID || e.ObservationOnly != parentObservation {
					t.Fatal("original event changed")
				}
			})
		}
	}
}

// The narrowing applies to exactly the four existing media notices. This
// checks propagation only; the pipeline has no policy, hooks or dispatch.
func TestVideoObservationDoesNotRelabelUnrelatedNotices(t *testing.T) {
	for _, parentObservation := range []bool{false, true} {
		pipe := core.NewAlertPipeline(zerolog.Nop(), 4)
		shield := startedShield(t, pipe)
		e := core.NewSecurityEvent("fictional-source", "message_received", core.SeverityInfo, "fixture")
		e.ObservationOnly = parentObservation
		shield.raiseAlert(e, core.SeverityInfo, "Fixture", "Fictional communication observation", "reply_chain_anomaly")
		got := pipe.GetAlerts(core.SeverityInfo, 4)
		if len(got) != 1 || got[0].ObservationOnly != parentObservation || got[0].Type != "reply_chain_anomaly" {
			t.Fatal("unrelated notice propagation changed")
		}
	}
}
