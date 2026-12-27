package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func TestOptionalSummaryFallback(t *testing.T) {
	var logs bytes.Buffer
	cr := CloudReporter{logger: zerolog.New(&logs)}
	var sent []CloudHeartbeat
	post := func(v any) error {
		h := v.(map[string]any)["heartbeat"].(CloudHeartbeat)
		sent = append(sent, h)
		if h.Exposure != nil {
			return errDeviceCounts
		}
		return nil
	}
	hb := CloudHeartbeat{InstanceID: "example", Timestamp: "fixed", Exposure: &ExposureCounts{Enrolled: 1, Fresh: 1}}
	cr.deliverHeartbeat(hb, post)
	cr.deliverHeartbeat(hb, post)
	if len(sent) != 3 || sent[0].Exposure == nil || sent[1].Exposure != nil || sent[2].Exposure != nil || hb.Exposure == nil {
		t.Fatal("bad fallback")
	}
	for _, h := range sent {
		if h.InstanceID != hb.InstanceID || h.Timestamp != hb.Timestamp {
			t.Fatal(h)
		}
	}
	if strings.Count(logs.String(), "enrolled device key") != 1 {
		t.Error(logs.String())
	}
	cr = CloudReporter{logger: zerolog.New(&logs)}
	n := 0
	for range 2 {
		cr.deliverHeartbeat(hb, func(any) error { n++; return errors.New("sensitive detail") })
	}
	if n != 2 || cr.countsRefused || strings.Contains(logs.String(), "sensitive") || strings.Count(logs.String(), "heartbeat failed") != 1 {
		t.Fatalf("unexpected retry or log: %d %s", n, logs.String())
	}
	var e Engine
	if e.runningCollectorTypes() == nil {
		t.Fatal("expected []")
	}
	e.SetCollectorTypes(func() []string { return []string{"nginx"} })
	if got := e.runningCollectorTypes(); len(got) != 1 || got[0] != "nginx" {
		t.Fatal(got)
	}
}

func TestV071OptionalCountsNeedInstance(t *testing.T) {
	for _, id := range []string{"", "  ", "studio"} {
		cfg := DefaultConfig()
		cfg.Cloud.Enabled = true
		cfg.Cloud.InstanceID = id
		cfg.Exposure.ShareFleetCounts = true
		warnings, errs := cfg.Validate()
		if len(errs) != 0 || strings.Contains(strings.Join(warnings, " "), "share_fleet_counts") != (id != "studio") {
			t.Fatalf("ID %q: warnings %v, errors %v", id, warnings, errs)
		}
		cfg.Exposure.ShareFleetCounts = false
		warnings, errs = cfg.Validate()
		if len(errs) != 0 || strings.Contains(strings.Join(warnings, " "), "share_fleet_counts") {
			t.Fatal(warnings, errs)
		}
	}
}

type v071Transport func(*http.Request) (*http.Response, error)

func (fn v071Transport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestV071IngestFallbackPreservesBase(t *testing.T) {
	old := httpClient
	t.Cleanup(func() { httpClient = old })
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"explicit", 400, "{\"code\":\"device_required_for_counts\"}", 2},
		{"legacy", 400, "{\"error\":\"Invalid enrolled-device exposure summary\"}", 2},
		{"bad counts", 400, "{\"code\":\"invalid_counts\"}", 1},
		{"denied", 403, "{\"code\":\"device_required_for_counts\"}", 1},
		{"unavailable", 503, "{}", 1}, {"accepted", 200, "{}", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Cloud.APIURL = "https://fleet.invalid/api"
			cr := CloudReporter{cfg: cfg, logger: zerolog.Nop()}
			count := 0
			httpClient = &http.Client{Transport: v071Transport(func(r *http.Request) (*http.Response, error) {
				count++
				var v struct {
					Type      string
					Heartbeat CloudHeartbeat
				}
				if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
					t.Fatal(err)
				}
				if r.URL.Path != "/api/ingest" || v.Type != "heartbeat" || v.Heartbeat.InstanceID != "paper" || (v.Heartbeat.Exposure != nil) != (count == 1) {
					t.Fatal("changed base check-in")
				}
				status := tc.status
				if count > 1 {
					status = 200
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
			})}
			cr.deliverHeartbeat(CloudHeartbeat{InstanceID: "paper", Exposure: &ExposureCounts{Enrolled: 1, Fresh: 1}}, cr.postIngest)
			if count != tc.want {
				t.Errorf("requests=%d want=%d", count, tc.want)
			}
		})
	}
}
