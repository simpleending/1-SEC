package iot

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// live plays minutes of a network. each gives the events of one minute.
func live(t *testing.T, s *Shield, from time.Time, minutes int, each func(at time.Time) []*core.SecurityEvent) time.Time {
	t.Helper()
	for range minutes {
		from = from.Add(time.Minute)
		s.at(from)
		send(t, s, each(from)...)
		s.tellSilent()
	}
	return from
}

const aDay = 24 * 60

func TestImportantDeviceGoesSilent(t *testing.T) {
	start := time.Date(2026, 11, 2, 0, 0, 0, 0, time.Local) // a Monday
	flow := func(from, to string, details ...any) *core.SecurityEvent {
		return event("network_connection", from, to, append([]any{"dest_port", 502, "protocol", "tcp", "state", "SF", "reported_by", "zeek"}, details...)...)
	}
	// Somebody else in the same log, each half hour.
	other := func(at time.Time) []*core.SecurityEvent {
		if at.Minute()%30 == 0 {
			return []*core.SecurityEvent{flow("10.0.0.50", "10.0.0.51")}
		}
		return nil
	}
	hourly := func(make func() *core.SecurityEvent, when func(time.Time) bool) func(time.Time) []*core.SecurityEvent {
		return func(at time.Time) []*core.SecurityEvent {
			out := other(at)
			if at.Minute() == 7 && when(at) {
				out = append(out, make())
			}
			return out
		}
	}
	always := func(time.Time) bool { return true }
	weekday := func(at time.Time) bool { return at.Weekday() != time.Saturday && at.Weekday() != time.Sunday }
	out := func() *core.SecurityEvent { return flow("10.0.0.9", "10.0.0.51") }
	dhcp := func() *core.SecurityEvent {
		return event("device_connect", "10.0.0.9", "", "mac_address", "00:11:22:33:44:09", "hostname", "plc-9", "reported_by", "zeek")
	}
	polled := func(state string, details ...any) func() *core.SecurityEvent {
		return func() *core.SecurityEvent {
			return flow("10.0.0.50", "10.0.0.9", append([]any{"state", state}, details...)...)
		}
	}
	const word = "10.0.0.9"
	for name, c := range map[string]struct {
		words  []any
		before func(time.Time) []*core.SecurityEvent
		days   int
		after  func(time.Time) []*core.SecurityEvent
		more   int // minutes
		want   int
	}{
		"gone":                        {words: []any{word}, before: hourly(out, always), days: 16, after: other, more: 3 * aDay, want: 1},
		"gone, by its MAC address":    {words: []any{"00:11:22:33:44:09"}, before: hourly(dhcp, always), days: 16, after: other, more: aDay, want: 1},
		"gone, by its name":           {words: []any{"PLC-9 "}, before: hourly(dhcp, always), days: 16, after: other, more: aDay, want: 1},
		"gone, and named twice":       {words: []any{"plc-9", word}, before: hourly(dhcp, always), days: 16, after: other, more: aDay, want: 1}, // the second is in the sum
		"it only answered, and stops": {words: []any{word}, before: hourly(polled("SF"), always), days: 16, after: hourly(polled("S0"), always), more: aDay, want: 1},
		"packets go on without a reply": {words: []any{word}, before: hourly(polled("SF"), always), days: 16,
			after: hourly(polled("", "action", "accept"), always), more: aDay, want: 1},
		"orders go on without a reply": {words: []any{word}, before: hourly(out, always), days: 16, after: hourly(func() *core.SecurityEvent {
			return event("protocol_message", "10.0.0.50", "10.0.0.9", "protocol", "modbus", "function_code", 3, "reported_by", "zeek")
		}, always), more: aDay, want: 1},
		"gone on a working day": {words: []any{word}, before: hourly(out, weekday), days: 16, after: other, more: 7 * aDay, want: 1},

		"not on the list":   {words: []any{"10.0.0.8"}, before: hourly(out, always), days: 16, after: other, more: 7 * aDay},
		"a laptop, no list": {before: hourly(out, weekday), days: 16, after: other, more: 7 * aDay},
		"goes on":           {words: []any{word}, before: hourly(out, always), days: 16, after: hourly(out, always), more: 3 * aDay},
		"still answers":     {words: []any{word}, before: hourly(out, always), days: 16, after: hourly(polled("SF"), always), more: aDay},
		"answers with data": {words: []any{word}, before: hourly(out, always), days: 16, after: hourly(polled("", "bytes_in", 900), always), more: aDay},
		"five hours":        {words: []any{word}, before: hourly(out, always), days: 16, after: other, more: 300},
		"first two weeks":   {words: []any{word}, before: hourly(out, always), days: 10, after: other, more: 3 * aDay},
		"weekend":           {words: []any{word}, before: hourly(out, weekday), days: 19, after: hourly(out, weekday), more: 3 * aDay},
		"once a day":        {words: []any{word}, before: hourly(out, func(at time.Time) bool { return at.Hour() == 8 }), days: 16, after: other, more: 1900},
		"once a week":       {words: []any{word}, before: hourly(out, func(at time.Time) bool { return at.Hour() == 8 && at.Weekday() == time.Monday }), days: 28, after: other, more: 7 * aDay},
		"the log stopped":   {words: []any{word}, before: hourly(out, always), days: 16, after: func(time.Time) []*core.SecurityEvent { return nil }, more: 3 * aDay},
		"another log goes on": {words: []any{word}, before: hourly(out, always), days: 16, after: func(time.Time) []*core.SecurityEvent {
			return []*core.SecurityEvent{flow("10.0.0.50", "10.0.0.51", "reported_by", "netflow", "bytes_in", 5)}
		}, more: aDay},
		"never in any log": {words: []any{"plc-77"}, before: other, days: 16, after: other, more: aDay},
		"a new one took over it": {words: []any{word}, before: hourly(dhcp, always), days: 16, after: hourly(func() *core.SecurityEvent {
			return event("device_connect", "10.0.0.9", "", "mac_address", "00:11:22:33:44:77", "reported_by", "zeek")
		}, always), more: aDay},
	} {
		t.Run(name, func(t *testing.T) {
			settings := map[string]any{"device_list": true}
			if c.words != nil {
				settings["important_devices"] = c.words
			}
			s, cp := startIn(t, "", settings)
			at := live(t, s, start, c.days*aDay, c.before)
			if got := says(cp, "device_silent"); len(got) != 0 {
				t.Fatalf("while it was there: %q", got)
			}
			live(t, s, at, c.more, c.after)
			got := says(cp, "device_silent")
			if len(got) != c.want {
				t.Fatalf("%d alerts, want %d: %q %+v", len(got), c.want, got, s.DeviceListStatus())
			}
			for _, a := range cp.ofType("device_silent") {
				if a.Severity != core.SeverityMedium || !a.ObservationOnly {
					t.Errorf("%v %v", a.Severity, a.ObservationOnly)
				}
			}
		})
	}
}

func TestSilentDeviceComesBack(t *testing.T) {
	folder := t.TempDir()
	on := map[string]any{"device_list": true, "important_devices": []any{"10.0.0.9", "plc-77"}}
	s, cp := startIn(t, folder, on)
	there := true
	each := func(at time.Time) []*core.SecurityEvent {
		out := []*core.SecurityEvent{}
		if at.Minute()%30 == 0 {
			out = append(out, event("iot_traffic", "10.0.0.50", "", "device_id", "hmi", "reported_by", "zeek"))
		}
		if there && at.Minute() == 7 {
			out = append(out, event("iot_traffic", "10.0.0.9", "", "device_id", "pump", "reported_by", "zeek"))
		}
		return out
	}
	at := live(t, s, time.Date(2026, 11, 2, 0, 0, 0, 0, time.Local), 15*aDay, each)
	if c := s.DeviceListStatus(); c.Important != 2 || c.ImportantNotHeard != 1 || c.ImportantSilent+c.ImportantLearning != 0 {
		t.Fatalf("%+v", c)
	}
	there = false
	at = live(t, s, at, 200, each)
	// A restart does not forget what was learned, nor that somebody was told.
	restart := func() {
		if err := s.Stop(); err != nil {
			t.Fatal(err)
		}
		s, cp = startIn(t, folder, on)
		s.at(at)
	}
	restart()
	at = live(t, s, at, aDay, each)
	if got := says(cp, "device_silent"); len(got) != 1 || !strings.Contains(got[0], "pump") && !strings.Contains(got[0], "10.0.0.9") {
		t.Fatal(got)
	}
	row := rows(t, s)["10.0.0.9"]
	view, _ := s.Devices("", 0)
	if !row.Important || row.SilentSince.IsZero() || len(view.NotHeard) != 1 || s.DeviceListStatus().ImportantSilent != 1 {
		t.Fatalf("%+v %v", row, view.NotHeard)
	}
	restart()
	at = live(t, s, at, aDay, each)
	if got := says(cp, "device_silent"); len(got) != 0 {
		t.Fatal("told again:", got)
	}
	there = true
	at = live(t, s, at, 120, each)
	if s.DeviceListStatus().ImportantSilent != 0 {
		t.Fatal("it is back")
	}
	there = false // the long failure did not become ordinary
	live(t, s, at, 400, each)
	if got := says(cp, "device_silent"); len(got) != 1 {
		t.Fatal("the second failure:", got)
	}
}

func TestImportantDevicesSetting(t *testing.T) {
	for name, c := range map[string]struct {
		settings map[string]any
		wrong    string
	}{
		"list":        {map[string]any{"device_list": true, "important_devices": []any{"plc-1", "10.0.0.1"}}, ""},
		"no list on":  {map[string]any{"important_devices": []any{"plc-1"}}, "needs device_list"},
		"text":        {map[string]any{"device_list": true, "important_devices": "plc-1"}, "must be a list"},
		"number":      {map[string]any{"device_list": true, "important_devices": []any{7}}, "in quotes"},
		"empty":       {map[string]any{"device_list": true, "important_devices": []any{" "}}, "in quotes"},
		"too many":    {map[string]any{"device_list": true, "important_devices": make([]any, maxImportant+1)}, "at most"},
		"nothing set": {map[string]any{"device_list": true}, ""},
	} {
		if err := ValidateSettings(maps.Clone(c.settings)); (err != nil) != (c.wrong != "") || err != nil && !strings.Contains(err.Error(), c.wrong) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
