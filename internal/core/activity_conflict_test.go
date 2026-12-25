package core

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func workflowReceipt(id, kind, req string) *SecurityEvent {
	e := activityFixture(kind)
	delete(e.Details, "process_id")
	e.ID, e.RequestID = id, req
	e.SourceIP = "192.0.2.10"
	return e
}

// Read the public JSON contract so this regression is executable on the original tag.
func disputedFields(t *testing.T, s ActivityStatus) (total uint64, active int) {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Total  uint64 `json:"relationship_conflicts"`
		Active int    `json:"retained_relationship_conflicts"`
	}
	if err = json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out.Total, out.Active
}

func TestActivityContradictoryReceiptNeverWinsByArrival(t *testing.T) {
	orders := [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	for _, order := range orders {
		tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
		now := time.Unix(1000, 0)
		tc.activity.now = func() time.Time { return now }
		events := []*SecurityEvent{workflowReceipt("receipt-a", "api_request", "calendar"), workflowReceipt("receipt-a", "api_request", "export"), workflowReceipt("receipt-b", "network_flow", "calendar")}
		for _, n := range order {
			tc.Observe(events[n])
			_ = tc.Status().Activity
		} // warm cached reports before correction
		tc.Observe(events[0])
		s := tc.Status().Activity
		total, active := disputedFields(t, s)
		if s.Total != 0 || total != 1 || active != 1 || s.Retained != 2 || s.Duplicates != 2 {
			t.Fatalf("order %v: groups=%d distinct_conflicts=%d retained_conflicts=%d rows=%d retries=%d", order, s.Total, total, active, s.Retained, s.Duplicates)
		}
		now = now.Add(activityWindow)
		s = tc.Status().Activity
		total, active = disputedFields(t, s)
		if total != 1 || active != 0 || s.Retained != 0 {
			t.Fatal("expired receipt should no longer abstain", s)
		}
		tc.Observe(events[0])
		tc.Observe(events[2])
		if tc.Status().Activity.Total != 1 {
			t.Fatal("expired conflict must not suppress a new window")
		}
	}
}

func TestActivityRecognizesAgreeingDeliveryAndSeparatesReportedScope(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	base := workflowReceipt("receipt-a", "api_request", "calendar")
	tc.Observe(base)
	duplicate := workflowReceipt("receipt-a", "api_request", "calendar")
	duplicate.Summary = "separate UI description not used as evidence"
	tc.Observe(duplicate)
	tc.Observe(workflowReceipt("receipt-b", "network_flow", "calendar"))
	for _, key := range []string{"tenant_id", "host_id", "workload_id"} {
		e := workflowReceipt("receipt-a", "api_request", "another")
		e.Details[key] = "other"
		tc.Observe(e)
	}
	s := tc.Status().Activity
	tot, active := disputedFields(t, s)
	if s.Total != 1 || s.Groups[0].Samples != 2 || s.Duplicates != 1 || tot != 0 || active != 0 {
		t.Fatal(s)
	}
	var groups []struct {
		Provenance string `json:"provenance"`
	}
	b, _ := json.Marshal(s.Groups)
	if err := json.Unmarshal(b, &groups); err != nil || groups[0].Provenance != "reported" {
		t.Fatalf("unexpected reported provenance: %s", b)
	}
}

func TestActivityProvenanceSeparatesSensorTransportAndOperatorClaims(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	r := testSensors(t)
	info, _ := enrollTestSensor(t, r, "example-office-sensor", false)
	for i, kind := range []string{"process_exec", "http_request"} {
		e := workflowReceipt([]string{"scan-a", "scan-b"}[i], kind, "catalogue")
		e.Module = "endpoint"
		e.Details["host_id"] = info.HostID
		if err := r.BindEvent(info, e); err != nil {
			t.Fatal(err)
		}
		tc.Observe(e)
	}
	s := tc.Status().Activity
	if s.Total != 1 {
		t.Fatal(s)
	}
	var group struct {
		Provenance string `json:"provenance"`
	}
	b, _ := json.Marshal(s.Groups[0])
	if err := json.Unmarshal(b, &group); err != nil || group.Provenance != "authenticated_sensor_transport" {
		t.Fatalf("unexpected transport provenance: %s", b)
	}
}

func TestActivityDisputedReceiptDoesNotAugmentUncontestedGroup(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	for _, data := range [][3]string{{"first", "api_request", "A"}, {"disputed", "network_flow", "A"}, {"third", "network_flow", "A"}, {"disputed", "network_flow", "B"}} {
		tc.Observe(workflowReceipt(data[0], data[1], data[2]))
	}
	s := tc.Status().Activity
	if s.Total != 1 || s.Groups[0].Samples != 2 || len(s.Groups[0].Sequences) != 2 || s.Groups[0].Sequences[0] != 3 || s.Groups[0].Sequences[1] != 1 {
		t.Fatal(s)
	}
}

func TestActivityConflictEvictionAndNoLifetimeExtension(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	now := time.Unix(5000, 0)
	tc.activity.now = func() time.Time { return now }
	tc.Observe(workflowReceipt("retained", "api_request", "A"))
	now = now.Add(activityWindow - time.Second)
	tc.Observe(workflowReceipt("retained", "api_request", "B"))
	now = now.Add(time.Second)
	if s := tc.Status().Activity; s.Retained != 0 {
		t.Fatal("duplicate extended lifetime", s)
	}
	// An evicted ID must not leave an unbounded tombstone.
	tc.Observe(workflowReceipt("retained", "api_request", "A"))
	tc.Observe(workflowReceipt("retained", "api_request", "B"))
	for i := 0; i < activityLimit; i++ {
		e := activityFixture("api_request")
		tc.Observe(e)
	}
	s := tc.Status().Activity
	total, active := disputedFields(t, s)
	if s.Evicted != 1 || s.Retained != activityLimit || len(tc.activity.seen) != activityLimit || total != 2 || active != 0 {
		t.Fatal(s)
	}
}

func TestActivitySourceIPAndSensorShapedMetadataAreNotIdentity(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	for _, spec := range [][2]string{{"first", "api_request"}, {"second", "network_flow"}} {
		e := workflowReceipt(spec[0], spec[1], "")
		e.Details["source_mode"] = "authenticated_sensor_transport"
		tc.Observe(e)
	}
	if s := tc.Status().Activity; s.Total != 0 || s.Retained != 2 {
		t.Fatal(s)
	}
}

func TestActivityCorrectsTransportLabelOnlyForMatchingHandle(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	r := testSensors(t)
	info, _ := enrollTestSensor(t, r, "example-office-sensor", false)
	e := workflowReceipt("a", "http_request", "calendar")
	e.Module = "endpoint"
	e.Details["host_id"] = info.HostID
	if err := r.BindEvent(info, e); err != nil {
		t.Fatal(err)
	}
	e.Sensor.CredentialID = "different-fixture"
	tc.Observe(e)
	if s := tc.Status().Activity; s.Missing != 1 || s.Retained != 0 {
		t.Fatal(s)
	}
}
