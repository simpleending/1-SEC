package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

func TestShortenedEventsAlwaysFit(t *testing.T) {
	many := map[string]any{}
	for i := range 3000 {
		many[fmt.Sprint("k", i)] = strings.Repeat("<", 900)
	}
	for _, limit := range []int{1 << 20, 64 << 10, 16 << 10} { // a bus can have a smaller limit
		for name, change := range map[string]func(*SecurityEvent){
			"one long field":   func(e *SecurityEvent) { e.Details["body"] = strings.Repeat("<", 2<<20) },
			"many fields":      func(e *SecurityEvent) { e.Details = many },
			"a long summary":   func(e *SecurityEvent) { e.Summary = strings.Repeat("ö", 1<<20) },
			"a long agent":     func(e *SecurityEvent) { e.UserAgent = strings.Repeat("&", 1<<20) },
			"raw bytes":        func(e *SecurityEvent) { e.RawData = make([]byte, 1<<20) },
			"no possible year": func(e *SecurityEvent) { e.Timestamp = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
			"no number":        func(e *SecurityEvent) { e.Details["score"] = math.NaN() },
			"not JSON":         func(e *SecurityEvent) { e.Details["call"] = func() {} },
		} {
			event := NewSecurityEvent("mail", "email_received", SeverityInfo, "read")
			change(event)
			tries := 0
			err := PublishShortened(func(e *SecurityEvent) error {
				tries++
				data, err := e.Marshal()
				if err != nil {
					return fmt.Errorf("marshaling event: %w", err)
				}
				if len(data) > limit {
					return fmt.Errorf("publishing: %w", nats.ErrMaxPayload)
				}
				return json.Unmarshal(data, &SecurityEvent{})
			}, event)
			if err != nil || !IsCut(event) || tries < 2 || event.Type != "email_received" {
				t.Errorf("%s, limit %d: %v after %d tries, marked %v", name, limit, err, tries, IsCut(event))
			}
		}
	}
}

func TestEventsThatFitStayWhole(t *testing.T) {
	event := NewSecurityEvent("mail", "email_received", SeverityInfo, "read")
	event.Details["body"] = "text"
	down := errors.New("the bus is down")
	if err := PublishShortened(func(*SecurityEvent) error { return down }, event); err != down || IsCut(event) {
		t.Errorf("a failure that can pass: %v, marked %v", err, IsCut(event))
	}
	if err := PublishShortened(func(*SecurityEvent) error { return nil }, event); err != nil || IsCut(event) || event.Details["body"] != "text" {
		t.Errorf("%v %+v", err, event)
	}
}
