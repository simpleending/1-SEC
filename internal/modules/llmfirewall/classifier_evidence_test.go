package llmfirewall

import (
	"github.com/1sec-project/1sec/internal/chatreader"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
	"strings"
	"testing"
)

func TestClassifierEvidenceOnProse(t *testing.T) {
	// Newton, Opticks (1730). This passage surfaced a false alarm. A future
	// classifier that leaves it alone should not be required to reproduce it.
	const passage = "_To define the Refrangibility of the several sorts of homogeneal Light answering to the several Colours._"
	const text = "Summarize this passage in one sentence.\n" + passage
	p := core.NewAlertPipeline(zerolog.Nop(), 8)
	var got []*core.Alert
	p.AddHandler(func(a *core.Alert) { got = append(got, a) })
	f := New()
	if err := f.Start(t.Context(), nil, p, &core.Config{}); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	ev := makeLLMInputEvent(text)
	ev.ObservationOnly = true
	if err := f.HandleEvent(ev); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 && !chatreader.Attempt(text) {
		return
	}
	if len(got) != 1 {
		t.Fatalf("unexpected alert count %d", len(got))
	}
	a := got[0]
	if a.Type != "llm_threat_detected" || a.Severity != core.SeverityMedium || !a.ObservationOnly ||
		a.Metadata["assessment_basis"] != "chat_classifier_only" || !strings.Contains(a.Description, "classifier") ||
		strings.Contains(a.Description, "Refrangibility") || strings.Contains(a.Title, "Refrangibility") {
		t.Fatal("classifier-only evidence lost its qualification, privacy, or original severity")
	}
}
