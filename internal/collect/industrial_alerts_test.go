package collect

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/iot"
	"github.com/rs/zerolog"
)

// The fields of the readers must be the ones that the checks look for.
func TestIndustrialRecordsReachTheChecks(t *testing.T) {
	folder := t.TempDir()
	limits := filepath.Join(folder, "limits.json")
	if err := os.WriteFile(limits, []byte(`{"limits":[{"device":"10.20.0.10","address":100,"scale":0.1,"high":400}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ends := `"id.orig_h":"10.20.0.66","id.orig_p":50000,"id.resp_h":"10.20.0.10","id.resp_p":502,"source_h":"10.20.0.66","source_p":50000,"destination_h":"10.20.0.10","destination_p":502,`
	suricata := `"src_ip":"10.20.0.66","src_port":50000,"dest_ip":"10.20.0.10","dest_port":502,`
	for name, c := range map[string]struct{ log, line, want string }{
		"limit, suricata":  {"", suricata + `"event_type":"modbus","modbus":{"request":{"function_raw":16,"unit_id":1,"write":{"address":99,"quantity":2,"data":"\u0000\u0001%\u001c"}}}`, "HIGH ot_out_of_range"},
		"inside, suricata": {"", suricata + `"event_type":"modbus","modbus":{"request":{"function_raw":6,"unit_id":1,"write":{"address":100,"data":3000}}}`, "MEDIUM modbus_write_command"},
		"limit, zeek":      {"modbus_detailed", ends + `"unit":1,"func":"WRITE_SINGLE_REGISTER","address":100,"quantity":1,"request_values":[9500]`, "HIGH ot_out_of_range"},
		"modbus read":      {"modbus", ends + `"unit":0,"func":"READ_HOLDING_REGISTERS"`, ""},
		"dnp3 restart":     {"dnp3", ends + `"fc_request":"COLD_RESTART"`, "CRITICAL dnp3_control_command"},
		"dnp3 read":        {"dnp3", ends + `"fc_request":"READ","fc_reply":"RESPONSE"`, ""},
		"s7 stop":          {"s7comm", ends + `"rosctr_code":1,"function_code":"0x29","function_name":"PLC Stop"`, "CRITICAL s7_control_command"},
		"s7 read":          {"s7comm", ends + `"rosctr_code":1,"function_code":"0x04","function_name":"Read Variable"`, ""},
		"s7 module":        {"s7comm", ends + `"rosctr_code":7,"function_code":"0x44","function_name":"Request: CPU Functions","subfunction_name":"Read SZL"`, ""},
		"cip reset":        {"cip", ends + `"direction":"request","cip_service_code":"0x05","class_id":"0x01"`, "CRITICAL cip_control_command"},
		"cip close":        {"cip", ends + `"direction":"request","cip_service_code":"0x4e","class_id":"0x06"`, ""},
		"cip, suricata":    {"", strings.Replace(suricata, `"dest_port":502`, `"dest_port":44818`, 1) + `"event_type":"enip","enip":{"request":{"command":"SendRRData","cip":{"service":"Write Data"}}}`, "MEDIUM cip_control_command"},
		"bacnet restart":   {"bacnet", ends + `"pdu_type":"CONFIRMED_REQUEST","pdu_service":"reinitialize_device"`, "bacnet_control_command"},
		"bacnet read":      {"bacnet", ends + `"pdu_type":"CONFIRMED_REQUEST","pdu_service":"read_property"`, ""},
		"bacnet who":       {"bacnet", ends + `"pdu_type":"UNCONFIRMED_REQUEST","pdu_service":"who_is"`, ""},
		"opc ua write":     {"opcua_binary", ends + `"msg_type":"MSG","identifier":673`, "MEDIUM opcua_suspicious_op"},
		"opc ua read":      {"opcua_binary", ends + `"msg_type":"MSG","identifier":631`, ""},
		"mqtt everything":  {"", suricata + `"event_type":"mqtt","mqtt":{"subscribe":{"topics":[{"topic":"#"}]}}`, "MEDIUM mqtt_wildcard_sub"},
		"mqtt broker":      {"", suricata + `"event_type":"mqtt","mqtt":{"subscribe":{"topics":[{"topic":"$SYS/#"}]}}`, "MEDIUM mqtt_sys_topic"},
		"mqtt one":         {"", suricata + `"event_type":"mqtt","mqtt":{"subscribe":{"topics":[{"topic":"home/door"}]}}`, ""},
		"a new laptop":     {"dhcp", `"mac":"a4:11:22:33:44:55","assigned_addr":"10.1.0.50","host_name":"anna"`, ""},
	} {
		var mu sync.Mutex
		var got []string
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
		pipeline.AddHandler(func(a *core.Alert) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, a.Severity.String()+" "+a.Type)
		})
		cfg := core.DefaultConfig()
		cfg.Bus.DataDir = t.TempDir()
		cfg.Modules[iot.ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"setpoint_limits": limits}}
		shield := iot.New()
		if err := shield.Start(context.Background(), nil, pipeline, cfg); err != nil {
			t.Fatal(err)
		}
		var events []*core.SecurityEvent
		ok := false
		if c.log == "" {
			events, ok = suricataEvents(t, "{"+c.line+"}")
		} else {
			events, ok = NewZeekCollector("", "").file(c.log+".log").read("{"+c.line+"}", zerolog.Nop())
		}
		if !ok || len(events) == 0 && name != "mqtt one" {
			t.Errorf("%s: not read", name)
		}
		for _, e := range events {
			if err := shield.HandleEvent(e); err != nil {
				t.Error(err)
			}
		}
		_ = shield.Stop()
		mu.Lock()
		slices.Sort(got)
		if all := strings.Join(got, ", "); all != c.want && (c.want == "" || len(got) != 1 || !strings.HasSuffix(all, " "+c.want)) {
			t.Errorf("%s: %q, want %q", name, all, c.want)
		} else {
			t.Log(name, all)
		}
		mu.Unlock()
	}
}
