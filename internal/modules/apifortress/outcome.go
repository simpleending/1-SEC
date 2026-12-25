package apifortress

import (
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/outcome"
)

// OutcomeStatus counts what the application reported doing with flagged requests.
func (f *Fortress) OutcomeStatus() outcome.Status { return f.outcomes.Status() }

func (f *Fortress) handleOutcome(event *core.SecurityEvent) {
	finding, alert := f.outcomes.Report(event)
	if alert == nil {
		return
	}
	if f.bus != nil {
		if err := f.bus.PublishEvent(finding); err != nil {
			f.logger.Error().Err(err).Msg("failed to publish outcome event")
		}
	}
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}
