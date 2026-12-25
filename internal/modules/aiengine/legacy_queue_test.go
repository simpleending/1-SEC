package aiengine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func queueEvent(i int, module string) *core.SecurityEvent {
	ev := core.NewSecurityEvent(module, "auth_failure", core.SeverityHigh, "synthetic")
	ev.ID, ev.SourceIP = fmt.Sprintf("e%d", i), "192.0.2.1"
	return ev
}

func queueEngine(t *testing.T, triage, deep *atomic.Int32) *Engine {
	e := legacyFixtureEngine(t, localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		io.Copy(io.Discard, req.Body)
		time.Sleep(2 * time.Millisecond)
		if req.URL.String() == legacyGeminiEndpoint(legacyGeminiTriage) {
			triage.Add(1)
			return legacyFixtureReply(200, legacyFixtureComplete(`{"score":0.9,"category":"auth","is_false_positive":false}`)), nil
		}
		deep.Add(1)
		return legacyFixtureReply(200, legacyFixtureComplete(`{"threat_level":0.1,"classification":"c","summary":"s","attack_chain":"","recommendations":[]}`)), nil
	}))
	e.enabled, e.correlator = true, NewEventCorrelator()
	e.triageQueue = make(chan *core.SecurityEvent, 1000)
	e.deepQueue = make(chan *analysisRequest, 100)
	return e
}

func TestBurstIsAnalysedOneByOne(t *testing.T) {
	var triage, deep atomic.Int32
	e := queueEngine(t, &triage, &deep)
	for i := range 40 {
		if err := e.HandleEvent(queueEvent(i, "auth_fortress")); err != nil {
			t.Fatal(err)
		}
	}
	go e.adviceWorker()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && (triage.Load() < 40 || deep.Load() < 40); {
		time.Sleep(5 * time.Millisecond)
	}
	if triage.Load() != 40 || deep.Load() != 40 {
		t.Fatalf("40 events gave %d triage and %d deep requests", triage.Load(), deep.Load())
	}
}

func TestFullQueueKeepsTheNewestEvents(t *testing.T) {
	var n atomic.Int32
	e := queueEngine(t, &n, &n)
	e.triageQueue = make(chan *core.SecurityEvent, 2)
	for i := range 5 {
		e.offerTriage(queueEvent(i, "auth_fortress"))
	}
	if a, b := <-e.triageQueue, <-e.triageQueue; a.ID != "e3" || b.ID != "e4" {
		t.Fatal(a.ID, b.ID)
	}
}

func TestHourlyRequestLimitAndCooldown(t *testing.T) {
	now := time.Now()
	p := &legacyGeminiProject{limit: 2}
	for i := range 3 {
		err := p.begin(now)
		if (err == nil) != (i < 2) {
			t.Fatalf("request %d: %v", i, err)
		}
		if err == nil {
			p.finish(time.Time{}, false)
		}
	}
	if !p.ready(now).Equal(now.Add(time.Hour)) {
		t.Fatal("the next request is not an hour away")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if p.wait(ctx) {
		t.Fatal("the limit did not hold the worker back")
	}
	if err := p.begin(now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	p.finish(time.Time{}, true)
	if !p.wait(context.Background()) {
		t.Fatal("a stopped project must let its queue empty")
	}
}

func TestPatternIsReportedOnceUntilSomethingIsNew(t *testing.T) {
	c := NewEventCorrelator()
	modules := []string{"auth_fortress", "network_guardian", "injection_shield"}
	for i := range 5000 {
		c.Track(queueEvent(i, modules[i%2]))
	}
	now := time.Now()
	var r reportedPatterns
	first := r.news(c.DetectPatterns(), now)
	if len(first) != 1 || len(first[0].Events) != maxCorrelated || first[0].EventCount != 5000 {
		t.Fatalf("%d patterns", len(first))
	}
	if n := len(r.news(c.DetectPatterns(), now.Add(30*time.Second))); n != 0 {
		t.Fatal("the same pattern was reported again")
	}
	c.Track(queueEvent(5001, modules[0]))
	if n := len(r.news(c.DetectPatterns(), now.Add(time.Minute))); n != 0 {
		t.Fatal("every new event makes a new report")
	}
	if n := len(r.news(c.DetectPatterns(), now.Add(11*time.Minute))); n != 1 {
		t.Fatal("new events were never reported")
	}
	c.Track(queueEvent(5002, modules[2]))
	if n := len(r.news(c.DetectPatterns(), now.Add(12*time.Minute))); n != 1 {
		t.Fatal("one more module was not reported")
	}
}
