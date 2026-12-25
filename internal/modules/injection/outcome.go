package injection

import (
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/outcome"
)

// OutcomeStatus counts what the application reported doing with flagged requests.
func (s *Shield) OutcomeStatus() outcome.Status { return s.outcomes.Status() }

func (s *Shield) handleOutcome(event *core.SecurityEvent) {
	finding, alert := s.outcomes.Report(event)
	if alert == nil {
		return
	}
	if s.bus != nil {
		if err := s.bus.PublishEvent(finding); err != nil {
			s.logger.Error().Err(err).Msg("failed to publish outcome event")
		}
	}
	if s.pipeline != nil {
		s.pipeline.Process(alert)
	}
}
