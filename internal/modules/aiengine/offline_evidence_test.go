package aiengine

import (
	"context"
	"github.com/1sec-project/1sec/internal/core"
	"testing"
)

func TestOfflineEvidenceOnlyLocalCorrelation(t *testing.T) {
	e := NewCorrelationOnly()
	if err := e.Start(context.Background(), nil, nil, &core.Config{}); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if e.enabled || e.correlator == nil || e.httpClient != nil || e.local != nil || e.openRouter != nil || e.purposeAdvisory != nil || e.triageQueue != nil {
		t.Fatal("expected only local correlation")
	}
	event := core.NewSecurityEvent("example", "capacity_notice", core.SeverityMedium, "Review capacity")
	event.SourceIP = "10.54.0.10"
	event.ObservationOnly = true
	if err := e.HandleEvent(event); err != nil {
		t.Fatal(err)
	}
	next := core.NewSecurityEvent("other", "capacity_report", core.SeverityMedium, "Capacity report")
	next.SourceIP = event.SourceIP
	related := e.correlator.GetCorrelated(next)
	if len(related) != 2 || related[1].ID != next.ID || related[0].ID != event.ID || !related[0].ObservationOnly {
		t.Fatal("local observation missing")
	}
}
