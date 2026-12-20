package aiengine

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestInputEvidenceSeparatedCorrelation(t *testing.T) {
	c := NewEventCorrelator()
	event := func(module string, tenant any) *core.SecurityEvent {
		e := core.NewSecurityEvent(module, "calendar_update", core.SeverityMedium, "review")
		e.SourceIP = "10.0.0.1"
		e.DestIP = "10.0.0.2"
		e.Details["tenant_id"] = tenant
		return e
	}
	a, b := event("calendar", "east"), event("report", "west")
	c.Track(a)
	c.Track(b)
	c.Track(event("report", "east"))
	c.Track(event("calendar", 5))
	sensor := event("calendar", "east")
	sensor.Sensor = &core.SensorEvidence{SensorID: "other", HostID: "other"}
	c.Track(sensor)
	if len(c.DetectPatterns()) != 0 || len(c.GetCorrelated(b)) != 1 {
		t.Fatal("unrelated events joined")
	}
	next := event("report", "east")
	if len(c.GetCorrelated(next)) != 3 {
		t.Fatal("related events lost")
	}
	c.Track(next)
	if groups := c.DetectPatterns(); len(groups) != 1 || len(groups[0].Events) != 3 {
		t.Fatal("incorrect grouping")
	}
}
