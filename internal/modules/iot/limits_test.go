package iot

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

const limitsFile = `{"limits":[
 {"device":"10.20.0.10","name":"reactor temperature","address":100,"scale":0.1,"low":0,"high":400,"unit":"C"},
 {"device":"10.20.0.10","address":101,"type":"int16","low":-50,"high":50},
 {"device":"10.20.0.10","address":110,"type":"float32","low":0,"high":400},
 {"device":"10.20.0.10","address":120,"type":"uint32","swap_words":true,"high":100000},
 {"device":"10.20.0.10","address":130,"unit_id":2,"high":5},
 {"device":"PLC-7","tag":"Reactor.Temp","low":0,"high":400,"unit":"C"},
 {"device":"PLC-7","tag":"Line_Speed","high":120}]}`

// write is a Modbus write as the sensor readers give it.
func write(to string, address int, value string, more ...any) *core.SecurityEvent {
	fields := append([]any{"protocol", "modbus", "function_code", 16, "address", address, "target", fmt.Sprintf("register %d", address), "value", value, "dest_port", 502, "unit_id", 1, "reported_by", "suricata"}, more...)
	return event("protocol_message", "10.20.0.66", to, fields...)
}

func setTag(tag, value string, more ...any) *core.SecurityEvent {
	return event("ot_command", "10.20.0.66", "10.20.0.17", append([]any{"protocol", "cip", "device_id", "plc-7", "command", "Write Tag", "target", tag, "value", value}, more...)...)
}

func TestSetpointLimits(t *testing.T) {
	folder := t.TempDir()
	settings := map[string]any{"setpoint_limits": saveFile(t, folder, "limits.json", limitsFile)}
	plc := "10.20.0.10"
	for name, c := range map[string]struct {
		e    *core.SecurityEvent
		want string // part of the text
	}{
		// Outside.
		"too hot":                      {write(plc, 100, "9500"), "reactor temperature (register 100) on 10.20.0.10 to 950 C (in the message: 9500). Your limit is 0 to 400 C"},
		"just above":                   {write(plc, 100, "4001"), "to 400.1 C"},
		"in the middle of a long list": {write(plc, 98, "1, 2, 9999, 4"), "to 999.9 C"},
		"negative number":              {write(plc, 101, "65436"), "to -100 (in the message: 65436)"},
		"floating point":               {write(plc, 110, "17402, 0"), "to 500"},
		"not a number at all":          {write(plc, 110, "32704, 0"), "to NaN"},
		"two words, low one first":     {write(plc, 120, "0, 2"), "to 131072"},
		"behind a gateway":             {write(plc, 130, "6", "unit_id", 2), "to 6"},
		"to all behind a gateway":      {write(plc, 130, "6", "unit_id", 0), "to 6"},
		"ten values in one message":    {write(plc, 100, "9500, 200"), "to 950 C (in the message: 9500). Your limit is 0 to 400 C; register 101 on 10.20.0.10 to 200"},
		"refused":                      {write(plc, 100, "9500", "refused", "IllegalDataValue"), "answered with an error (IllegalDataValue)"},
		"by tag":                       {setTag("reactor.temp", "950"), "to 950 C"},
		"by tag, with a unit":          {setTag("Reactor.Temp ", "950 C"), "to 950 C"},
		"by tag, as 9.5e2":             {setTag("Reactor.Temp", "9.5e2"), "to 950 C"},
		"by tag, too big to hold":      {setTag("Reactor.Temp", "1e999"), "+Inf"},
		"by tag, below":                {setTag("Reactor.Temp", "-1"), "to -1 C"},
		"register in the name":         {event("ot_command", "10.20.0.66", plc, "protocol", "modbus", "command", "write", "target", "HR_100", "value", "9500"), "to 950 C"},
		"unknown order with a value":   {setTag("Reactor.Temp", "950", "command", "Setpoint_Update"), "to 950 C"},
		"in an engineer's name":        {setTag("Reactor.Temp", "950", "operator", "anna", "identity_verified", true, "src_zone", "engineering"), "to 950 C"},
		// Not readable.
		"half of a floating point":   {write(plc, 111, "17402"), "unread"},
		"the other half":             {write(plc, 110, "17402"), "unread"},
		"a mask":                     {write(plc, 100, "", "function_code", 22), "unread"},
		"values missing, one inside": {write(plc, 95, "", "quantity", 10), "unread"},
		"tag with a decimal comma":   {setTag("Reactor.Temp", "1,5"), "unread"},
		"tag in hex":                 {setTag("Reactor.Temp", "0x3b6"), "unread"},
		"tag with words":             {setTag("Reactor.Temp", "max"), "unread"},
		// Ordinary.
		"inside":                        {write(plc, 100, "2000"), ""},
		"exactly the limit":             {write(plc, 100, "4000"), ""},
		"floating point, the limit":     {write(plc, 110, "17352, 0"), ""},
		"next register":                 {write(plc, 102, "65000"), ""},
		"before it":                     {write(plc, 99, "65000"), ""},
		"ends before it":                {write(plc, 97, "65000, 65000, 65000"), ""},
		"other controller":              {write("10.20.0.11", 100, "9500"), ""},
		"other unit behind the gateway": {write(plc, 130, "600"), ""},
		"two words inside":              {write(plc, 120, "34464, 1"), ""},
		"a read":                        {write(plc, 100, "9500", "function_code", 3), ""},
		"a read by its name":            {setTag("Reactor.Temp", "950", "command", "Read Tag"), ""},
		"coil with the same number":     {write(plc, 100, "1", "function_code", 5, "target", "coil 100", "address", nil), ""},
		"tag inside":                    {setTag("Reactor.Temp", "80 C"), ""},
		"tag with half a name":          {setTag("Reactor.TempAlarm", "950"), ""},
		"no upper edge problem":         {setTag("Line_Speed", "-5"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			s, cp := startIn(t, folder, settings)
			if c.e.Details["address"] == nil {
				delete(c.e.Details, "address")
			}
			send(t, s, c.e, c.e)
			outside, unread := cp.ofType("ot_out_of_range"), cp.ofType("ot_limit_unchecked")
			switch {
			case c.want == "":
				if len(outside)+len(unread) != 0 {
					t.Error(cp.alertTitles())
				}
			case c.want == "unread":
				if len(outside) != 0 || len(unread) != 1 || unread[0].Severity != core.SeverityMedium {
					t.Error(cp.alertTitles())
				}
			default:
				if len(unread) != 0 || len(outside) != 1 || outside[0].Severity != core.SeverityHigh || !outside[0].ObservationOnly || !strings.Contains(outside[0].Description, c.want) {
					t.Error(cp.alertTitles())
					for _, a := range outside {
						t.Error(a.Description)
					}
				}
			}
		})
	}
}

// The limit of the owner counts instead of the general range and of the learned one.
func TestOwnLimitReplacesTheGeneralRange(t *testing.T) {
	folder := t.TempDir()
	order := func(value string) *core.SecurityEvent {
		return event("ot_command", "10.20.0.2", "10.20.0.17", "protocol", "cip", "device_id", "plc-7", "command", "Write Tag", "target", "furnace_temperature", "value", value)
	}
	plain, without := startIn(t, folder, nil)
	send(t, plain, order("1200"))
	if len(without.ofType("ot_out_of_range")) != 1 {
		t.Fatal("the general range must report 1200")
	}
	s, cp := startIn(t, folder, map[string]any{"setpoint_limits": saveFile(t, folder, "limits.json", `{"limits":[{"device":"plc-7","tag":"Furnace_Temperature","low":600,"high":1300}]}`)})
	for range knownValues + 5 {
		send(t, s, order("650"))
	}
	send(t, s, order("1299"))
	if len(cp.ofType("ot_out_of_range")) != 0 {
		t.Fatalf("%v", cp.alertTitles())
	}
	send(t, s, order("20"), order("1301"))
	if len(cp.ofType("ot_out_of_range")) != 1 {
		t.Fatalf("one alert in ten minutes for one value: %v", cp.alertTitles())
	}
	if st := s.SetpointLimitStatus(); !st.Configured || st.Limits != 1 || st.Checked != knownValues+8 || st.Outside != 2 {
		t.Fatalf("%+v", st)
	}
}

func TestLimitFileIsCheckedAtStart(t *testing.T) {
	folder := t.TempDir()
	one := func(text string) string { return `{"limits":[` + text + `]}` }
	for name, content := range map[string]string{
		"empty": `{}`, "no list": `{"limits":[]}`, "not JSON": `limits: 1`, "more after it": one(`{"device":"a","tag":"b","low":1}`) + "{}",
		"unknown word": one(`{"device":"a","tag":"b","low":1,"max":5}`), "null": one(`null`),
		"no device": one(`{"tag":"b","low":1}`), "no place": one(`{"device":"a","low":1}`), "two places": one(`{"device":"a","tag":"b","address":1,"low":1}`),
		"no limit": one(`{"device":"a","tag":"b"}`), "turned around": one(`{"device":"a","tag":"b","low":5,"high":1}`), "text as number": one(`{"device":"a","tag":"b","low":"5"}`),
		"scale 0": one(`{"device":"a","tag":"b","low":5,"scale":0}`), "address too high": one(`{"device":"a","address":70000,"low":5}`), "unknown type": one(`{"device":"a","address":7,"type":"real","low":5}`),
		"type for a tag": one(`{"device":"a","tag":"b","type":"int16","low":5}`), "swap one word": one(`{"device":"a","address":7,"swap_words":true,"low":5}`), "unit": one(`{"device":"a","address":7,"unit_id":300,"low":5}`),
		"same address twice": one(`{"device":"10.0.0.1","address":7,"low":5},{"device":"10.0.0.1","address":7,"unit_id":1,"low":6}`), "same tag twice": one(`{"device":"A","tag":"b","low":5},{"device":"a","tag":"B","low":6}`),
		"too big to hold": one(`{"device":"a","tag":"b","high":1e999}`),
	} {
		if err := ValidateSettings(map[string]any{"setpoint_limits": saveFile(t, folder, "bad.json", content)}); err == nil || !strings.Contains(err.Error(), "setpoint_limits") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, value := range []any{5, "", folder, folder + "/missing.json"} {
		if ValidateSettings(map[string]any{"setpoint_limits": value}) == nil {
			t.Errorf("%v must be refused", value)
		}
	}
	good := one(`{"device":"10.0.0.1","address":7,"unit_id":1,"low":5},{"device":"10.0.0.1","address":7,"unit_id":2,"low":6}`)
	if err := ValidateSettings(map[string]any{"setpoint_limits": saveFile(t, folder, "good.json", "\xef\xbb\xbf"+good)}); err != nil {
		t.Error(err)
	}
}

func TestBigNumberInALearnedValue(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), nil)
	for i := range knownValues + 5 {
		send(t, s, setTag("pump", fmt.Sprint(10+i%3)))
	}
	send(t, s, setTag("pump", "1e6")) // it was read as 1
	if len(cp.ofType("ot_out_of_range")) != 1 {
		t.Fatalf("%v", cp.alertTitles())
	}
}
