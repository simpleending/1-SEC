package llmfirewall

import (
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/outcome"
)

// OutcomeStatus counts what the application reported doing with flagged prompts.
func (f *Firewall) OutcomeStatus() outcome.Status { return f.outcomes.Status() }

func (f *Firewall) handleOutcome(event *core.SecurityEvent) {
	finding, alert := f.outcomes.Report(event)
	if alert == nil {
		return
	}
	if f.bus != nil {
		_ = f.bus.PublishEvent(finding)
	}
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}
