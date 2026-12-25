package api

import (
	"encoding/json"
	"fmt"
	"github.com/1sec-project/1sec/internal/core"
	"strings"
	"testing"
	"time"
)

func TestAuthenticatedTransportCoverage(t *testing.T) {
	s, _ := sensorServer(t)
	const token = "operator-secret"
	enroll := func(id string) string {
		w := sensorRequest(s, "POST", "/api/v1/sensors", token, fmt.Sprintf(`{"id":%q,"host_id":"declared-host","scopes":[{"module":"demo","type":"example"}]}`, id))
		var v struct {
			Token string `json:"token"`
		}
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Token == "" {
			t.Fatalf("enroll %s %d", id, w.Code)
		}
		return v.Token
	}
	a := enroll("aaa")
	_ = enroll("bbb")
	type row struct {
		ID       string `json:"id"`
		Coverage *struct {
			State     string     `json:"state"`
			Accepted  *uint64    `json:"broker_acknowledged"`
			Observed  *time.Time `json:"last_ack_reported_event_time"`
			Age       *int64     `json:"last_ack_reported_age_seconds"`
			Received  *time.Time `json:"last_ack_at"`
			Delivered *uint64    `json:"delivered"`
		} `json:"coverage"`
	}
	read := func(opt string) []row {
		t.Helper()
		w := sensorRequest(s, "GET", "/api/v1/sensors"+opt, token, "")
		var v struct {
			Sensors []row `json:"sensors"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Sensors) != 2 {
			t.Fatal(w.Code)
		}
		return v.Sensors
	}
	if read("")[0].Coverage != nil {
		t.Fatal("optional contract leaked onto legacy path")
	}
	if w := sensorRequest(s, "GET", "/api/v1/sensors?coverage=1", a, ""); w.Code != 403 {
		t.Fatal("sensor could read peer health")
	}
	expected := func(i int, n uint64) row {
		t.Helper()
		r := read("?coverage=1")[i]
		if r.Coverage == nil || r.Coverage.Accepted == nil || *r.Coverage.Accepted != n || r.Coverage.Delivered != nil {
			t.Fatalf("bad count %+v", r.Coverage)
		}
		return r
	}
	expected(0, 0)
	expected(1, 0)
	w := sensorRequest(s, "POST", "/api/v1/events", a, `{"type":"forbidden","module":"demo"}`)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	expected(0, 0)
	post := func(p string) {
		t.Helper()
		w := sensorRequest(s, "POST", "/api/v1/events", a, p)
		if w.Code != 202 {
			t.Fatalf("ingest: %s", w.Body.String())
		}
	}
	post(`{"type":"example","module":"demo","details":{"tenant_id":"bbb","delivered":42}}`)
	r := expected(0, 1)
	if r.Coverage.Observed != nil || r.Coverage.Age != nil || r.Coverage.Received == nil {
		t.Fatal("missing source clock was replaced with receipt")
	}
	expected(1, 0)
	past := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	post(fmt.Sprintf(`{"type":"example","module":"demo","timestamp":%q}`, past.Format(time.RFC3339)))
	r = expected(0, 2)
	if r.Coverage.Observed == nil || !r.Coverage.Observed.Equal(past) || r.Coverage.Age == nil || *r.Coverage.Age < 172799 {
		t.Fatal("receipt refreshed old evidence")
	}
	future := time.Now().UTC().Add(time.Hour)
	post(fmt.Sprintf(`{"type":"example","module":"demo","timestamp":%q}`, future.Format(time.RFC3339)))
	r = expected(0, 3)
	if r.Coverage.Age != nil {
		t.Fatal("future source time accepted")
	}
	w = sensorRequest(s, "POST", "/api/v1/sensors/aaa/rotate", token, "{}")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if expected(0, 0).Coverage.Received != nil {
		t.Fatal("old grant survived rotation")
	}
}

func TestStatusSourceCoverageRedacted(t *testing.T) {
	s, e := sensorServer(t)
	e.Config.Collectors.Enabled = true
	e.Config.Collectors.Sources = []core.CollectorConfig{{Type: "nginx", LogPath: "private-path", Tag: "private-tag"}}
	w := sensorRequest(s, "GET", "/api/v1/status", "operator-secret", "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var v struct {
		Sources json.RawMessage `json:"file_source_coverage"`
	}
	if json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Sources) == 0 {
		t.Fatal("missing source ledger")
	}
	for _, key := range []string{"private-path", "private-tag"} {
		if strings.Contains(string(v.Sources), key) {
			t.Fatal("private source disclosed")
		}
	}
	if !strings.Contains(string(v.Sources), "not_started") {
		t.Fatalf("unexpected source status: %s", v.Sources)
	}
}
