package collect

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func orderShape(events []*core.SecurityEvent) string {
	var out []string
	for _, e := range events {
		line := fmt.Sprintf("%s %s>%s", e.Type, e.SourceIP, e.DestIP)
		for _, key := range []string{"protocol", "function_code", "function_name", "target", "address", "quantity", "unit_id", "object_class", "value", "refused", "payload", "broadcast", "mac_address", "hostname", "vendor", "model", "firmware_version", "device_type"} {
			if v, ok := e.Details[key]; ok {
				line += fmt.Sprintf(" %s=%v", key, v)
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, " | ")
}

const nothing = "nothing to check"

// The records have the form that the loggers of Suricata 8.0.0 write. The
// workflow real-plant.yml reads records of the real program.
func TestSuricataIndustrialRecords(t *testing.T) {
	line := func(kind, from string, fromPort int, to string, toPort int, rest string) string {
		return fmt.Sprintf(`{"timestamp":"2027-01-01T10:00:00.000000+0000","flow_id":1,"event_type":"%s","src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":%d,"proto":"TCP",%s}`, kind, from, fromPort, to, toPort, rest)
	}
	plc := func(kind, rest string, port int) string {
		return line(kind, "10.20.0.66", 50000, "10.20.0.10", port, rest)
	}
	modbus := func(request, response string) string {
		return plc("modbus", `"modbus":{"id":1,"request":{"transaction_id":1,"protocol_id":0,"unit_id":1,"category":"PUBLIC_ASSIGNED","error_flags":"NONE",`+request+`}`+response+`}`, 502)
	}
	for name, c := range map[string]struct{ line, want string }{
		"modbus, one register": {modbus(`"function_raw":6,"function_code":"WrSingleReg","access_type":"WRITE | HOLDING | SINGLE","write":{"address":100,"data":9500}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=6 function_name=Write Single Register target=register 100 address=100 quantity=1 unit_id=1 value=9500"},
		"modbus, registers as plain text": {modbus(`"function_raw":16,"function_code":"WrMultRegs","write":{"address":100,"quantity":2,"data":"\u0000P\u0001\u0002"}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=16 function_name=Write Multiple Registers target=register 100 address=100 quantity=2 unit_id=1 value=80, 258"},
		"modbus, registers with high bytes": {modbus(`"function_raw":16,"write":{"address":100,"quantity":2,"data":"C\\x96\u0000\\xff"}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=16 function_name=Write Multiple Registers target=register 100 address=100 quantity=2 unit_id=1 value=17302, 255"},
		"modbus, bytes that are a letter": {modbus(`"function_raw":16,"write":{"address":7,"quantity":1,"data":"é"}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=16 function_name=Write Multiple Registers target=register 7 address=7 quantity=1 unit_id=1 value=50089"},
		"modbus, too few bytes": {modbus(`"function_raw":16,"write":{"address":7,"quantity":3,"data":"ab"}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=16 function_name=Write Multiple Registers target=register 7 address=7 quantity=3 unit_id=1"},
		"modbus, coil on": {modbus(`"function_raw":5,"write":{"address":3,"data":65280}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=5 function_name=Write Single Coil target=coil 3 quantity=1 unit_id=1 value=1"},
		"modbus, many coils": {modbus(`"function_raw":15,"write":{"address":3,"quantity":10,"data":"\u0001\u0002"}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=15 function_name=Write Multiple Coils target=coil 3 quantity=10 unit_id=1"},
		"modbus, mask": {modbus(`"function_raw":22,"write":{"address":100,"and_mask":242,"or_mask":37}`, ""),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=22 function_name=Mask Write Register target=register 100 address=100 unit_id=1"},
		"modbus, refused": {modbus(`"function_raw":6,"write":{"address":100,"data":1}`, `,"response":{"function_raw":6,"exception":{"raw":2,"code":"IllegalDataAddr"}}`),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=6 function_name=Write Single Register target=register 100 address=100 quantity=1 unit_id=1 value=1 refused=IllegalDataAddr"},
		"modbus, read": {modbus(`"function_raw":3,"read":{"address":0,"quantity":10}`, `,"response":{"function_raw":3,"read":{"data":"x"}}`),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=3 function_name=Read Holding Registers unit_id=1"},
		"modbus, seen from the controller": {line("modbus", "10.20.0.10", 502, "10.20.0.66", 50000, `"modbus":{"id":1,"request":{"function_raw":3}}`),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=modbus function_code=3 function_name=Read Holding Registers"},
		"modbus, only an answer": {plc("modbus", `"modbus":{"id":1,"response":{"function_raw":3}}`, 502), nothing},
		"modbus, no number":      {plc("modbus", `"modbus":{"id":1,"request":{"function_code":"x"}}`, 502), ""},

		"dnp3, restart": {plc("dnp3", `"dnp3":{"type":"request","src":1,"dst":10,"application":{"function_code":13,"objects":[],"complete":true}}`, 20000),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=dnp3 function_code=13 function_name=COLD RESTART"},
		"dnp3, unsolicited answer": {plc("dnp3", `"dnp3":{"type":"unsolicited_response","application":{"function_code":130}}`, 20000), nothing},
		"dnp3, answer":             {plc("dnp3", `"dnp3":{"type":"response","application":{"function_code":129}}`, 20000), nothing},
		"dnp3, no number":          {plc("dnp3", `"dnp3":{"type":"request"}`, 20000), ""},

		"cip, write a tag": {plc("enip", `"enip":{"request":{"command":"SendRRData","status":"Success","cip":{"service":"Write Data"}}}`, 44818),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=cip function_code=77 function_name=Write Data"},
		"cip, reset the device": {plc("enip", `"enip":{"request":{"command":"SendRRData","cip":{"service":"Reset","class_name":"Identity","path":[]}}}`, 44818),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=cip function_code=5 function_name=Reset object_class=1"},
		"cip, close a connection": {plc("enip", `"enip":{"request":{"command":"SendRRData","cip":{"service":"Read Write Modify Data","class_name":"Connection Manager"}}}`, 44818),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=cip function_code=78 function_name=Forward Close object_class=6"},
		"cip, several in one": {plc("enip", `"enip":{"request":{"command":"SendUnitData","cip":{"service":"Multiple Service Packet","multiple":[{"service":"Read Data"},{"service":"unknown-153","class_name":"unknown-96"}]}}}`, 44818),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=cip function_code=76 function_name=Read Data | protocol_message 10.20.0.66>10.20.0.10 protocol=cip function_code=153 function_name=unknown-153 object_class=96"},
		"enip, who are you": {plc("enip", `"enip":{"request":{"command":"ListIdentity","status":"Success"},"response":{"command":"ListIdentity","identity":{"protocol_version":1,"revision":"32.11","vendor_id":"Rockwell Automation/Allen-Bradley","device_type":"Programmable Logic Controller","product_code":166,"status":96,"serial":1,"product_name":"1756-L81E/B","state":3}}}`, 44818),
			"device_connect 10.20.0.10> protocol=enip vendor=Rockwell Automation/Allen-Bradley model=1756-L81E/B firmware_version=32.11 device_type=Programmable Logic Controller | protocol_message 10.20.0.66>10.20.0.10 protocol=enip function_name=List Identity"},
		"enip, register": {plc("enip", `"enip":{"request":{"command":"RegisterSession"}}`, 44818), nothing},

		"mqtt, connect with a password": {plc("mqtt", `"mqtt":{"connect":{"qos":0,"retain":false,"dup":false,"protocol_string":"MQTT","protocol_version":5,"flags":{"username":true,"password":true},"client_id":"a","username":"user","password":"s3cret-pass"}}`, 1883),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=mqtt function_name=connect"},
		"mqtt, everything please": {plc("mqtt", `"mqtt":{"subscribe":{"qos":1,"message_id":1,"topics":[{"topic":"#","qos":0}]}}`, 1883),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=mqtt function_name=subscribe payload=subscribe #"},
		"mqtt, everything, shared": {plc("mqtt", `"mqtt":{"subscribe":{"topics":[{"topic":"$share/g/#"},{"topic":"$SYS/#"},{"topic":"$SYS/broker/uptime"}]}}`, 1883),
			"protocol_message 10.20.0.66>10.20.0.10 protocol=mqtt function_name=subscribe payload=subscribe # $SYS"},
		"mqtt, a part of it": {plc("mqtt", `"mqtt":{"subscribe":{"topics":[{"topic":"homeassistant/#"},{"topic":"zigbee2mqtt/+/set"},{"topic":"a#b"}]}}`, 1883), nothing},
		"mqtt, a message":    {plc("mqtt", `"mqtt":{"publish":{"topic":"door/code","message":"1234"}}`, 1883), nothing},

		"arp, answer": {`{"timestamp":"2027-01-01T10:00:00.000000+0000","event_type":"arp","proto":"ARP","arp":{"hw_type":"ethernet","proto_type":"ipv4","opcode":"reply","src_mac":"00:11:22:33:44:55","src_ip":"10.20.0.10","dest_mac":"00:11:22:33:44:66","dest_ip":"10.20.0.66"}}`,
			"device_connect 10.20.0.10> mac_address=00:11:22:33:44:55"},
		"arp, looking for a free address": {`{"event_type":"arp","arp":{"opcode":"request","src_mac":"00:11:22:33:44:55","src_ip":"0.0.0.0","dest_ip":"10.20.0.66"}}`, nothing},
		"arp, empty":                      {`{"event_type":"arp","arp":{}}`, ""},
		"dhcp, an address": {line("dhcp", "10.1.0.1", 67, "10.1.0.50", 68, `"dhcp":{"type":"reply","id":1,"client_mac":"a4:11:22:33:44:55","assigned_ip":"10.1.0.50","dhcp_type":"ack","hostname":"anna-laptop\u001b[31m"}`),
			"device_connect 10.1.0.50> protocol=dhcp mac_address=a4:11:22:33:44:55 hostname=anna-laptop"},
		"dhcp, offer":              {line("dhcp", "10.1.0.1", 67, "10.1.0.50", 68, `"dhcp":{"type":"reply","client_mac":"a4:11:22:33:44:55","assigned_ip":"10.1.0.50","dhcp_type":"offer"}`), nothing},
		"dhcp, only a question":    {line("dhcp", "10.1.0.1", 67, "10.1.0.50", 68, `"dhcp":{"type":"reply","client_mac":"a4:11:22:33:44:55","assigned_ip":"0.0.0.0","dhcp_type":"ack"}`), nothing},
		"dhcp, hostile host names": {line("dhcp", "10.1.0.1", 67, "10.1.0.50", 68, `"dhcp":{"dhcp_type":"ack","client_mac":"a4:11:22:33:44:55","assigned_ip":"not an address","hostname":5}`), "device_connect > protocol=dhcp mac_address=a4:11:22:33:44:55 hostname=5"},
	} {
		events, ok := suricataEvents(t, c.line)
		checkOrders(t, name, events, ok, c.want)
	}
}

func checkOrders(t *testing.T, name string, events []*core.SecurityEvent, ok bool, want string) {
	t.Helper()
	got := orderShape(events)
	if !ok {
		got = "" // damaged
	} else if got == "" {
		got = nothing
	}
	if strings.Replace(got, "anna-laptop [31m", "anna-laptop", 1) != want {
		t.Errorf("%s:\n got %s\nwant %s", name, got, want)
	}
	for _, e := range events {
		if !e.ObservationOnly || core.EventMayAffectLocalResponse(e) {
			t.Errorf("%s may lead to a block", name)
		}
		if text := fmt.Sprint(e.Details, e.Summary); strings.Contains(text, "s3cret-pass") || strings.ContainsRune(text, 0x1b) {
			t.Errorf("%s keeps what it must not: %s", name, text)
		}
	}
}

func TestZeekIndustrialRecords(t *testing.T) {
	ends := `"ts":1798797600.0,"uid":"C1","id.orig_h":"10.20.0.66","id.orig_p":50000,"id.resp_h":"10.20.0.10","id.resp_p":502,`
	there := ends + `"is_orig":true,"source_h":"10.20.0.66","source_p":50000,"destination_h":"10.20.0.10","destination_p":502,`
	back := ends + `"is_orig":false,"source_h":"10.20.0.10","source_p":502,"destination_h":"10.20.0.66","destination_p":50000,`
	const from = "protocol_message 10.20.0.66>10.20.0.10 protocol="
	for name, c := range map[string]struct{ log, line, want string }{
		"modbus, write":             {"modbus", ends + `"tid":1,"unit":1,"func":"WRITE_SINGLE_REGISTER","pdu_type":"REQ"`, from + "modbus function_code=6 function_name=Write Single Register unit_id=1"},
		"modbus, answer":            {"modbus", ends + `"func":"WRITE_SINGLE_REGISTER","pdu_type":"RESP"`, nothing},
		"modbus, older, no kind":    {"modbus", ends + `"func":"READ_COILS"`, from + "modbus function_code=1 function_name=Read Coils"},
		"modbus, refusal":           {"modbus", ends + `"func":"READ_COILS_EXCEPTION","exception":"ILLEGAL_DATA_ADDRESS"`, nothing},
		"modbus, unknown number":    {"modbus", ends + `"func":"unknown-99"`, from + "modbus function_code=99 function_name=Function 99"},
		"modbus, unknown name":      {"modbus", ends + `"func":"SOMETHING_NEW"`, ""},
		"modbus detailed, two":      {"modbus_detailed", ends + `"tid":1,"unit":1,"func":"WRITE_MULTIPLE_REGISTERS","address":100,"quantity":2,"request_values":[9500,7],"matched":true`, from + "modbus function_code=16 function_name=Write Multiple Registers target=register 100 address=100 quantity=2 unit_id=1 value=9500, 7"},
		"modbus detailed, coil":     {"modbus_detailed", ends + `"unit":1,"func":"WRITE_SINGLE_COIL","address":3,"quantity":1,"request_values":[1]`, from + "modbus function_code=5 function_name=Write Single Coil target=coil 3 quantity=1 unit_id=1 value=1"},
		"modbus detailed, no value": {"modbus_detailed", ends + `"unit":1,"func":"WRITE_SINGLE_REGISTER","address":3`, from + "modbus function_code=6 function_name=Write Single Register target=register 3 address=3 unit_id=1"},
		"modbus detailed, bad":      {"modbus_detailed", ends + `"unit":1,"func":"WRITE_SINGLE_REGISTER","address":3,"request_values":[-5]`, from + "modbus function_code=6 function_name=Write Single Register target=register 3 address=3 unit_id=1"},
		"modbus detailed, read":     {"modbus_detailed", ends + `"unit":1,"func":"READ_HOLDING_REGISTERS","address":0,"quantity":2,"response_values":[1,2]`, from + "modbus function_code=3 function_name=Read Holding Registers unit_id=1"},
		"modbus mask":               {"modbus_mask_write_register", there + `"func":"MASK_WRITE_REGISTER","request_response":"REQUEST","address":100,"and_mask":1,"or_mask":2`, from + "modbus function_code=22 function_name=Mask Write Register target=register 100 address=100 quantity=1"},
		"modbus read and write":     {"modbus_read_write_multiple_registers", there + `"request_response":"REQUEST","write_start_address":100,"unit":6,"write_registers":[9500,7],"read_start_address":0,"read_quantity":1`, from + "modbus function_code=23 function_name=Read Write Multiple Registers target=register 100 address=100 quantity=2 unit_id=6 value=9500, 7"},
		"modbus read and answer":    {"modbus_read_write_multiple_registers", back + `"request_response":"RESPONSE","read_registers":[1]`, nothing},

		"dnp3":                    {"dnp3", ends + `"fc_request":"WARM_RESTART","fc_reply":"RESPONSE","iin":0`, from + "dnp3 function_code=14 function_name=WARM RESTART"},
		"dnp3, by itself":         {"dnp3", ends + `"fc_reply":"UNSOLICITED_RESPONSE","iin":0`, nothing},
		"dnp3, unknown":           {"dnp3", ends + `"fc_request":"unknown-77"`, from + "dnp3 function_code=77 function_name=FUNCTION 77"},
		"dnp3 control, trip":      {"dnp3_control", there + `"block_type":"Control_Relay_Output_Block","function_code":"OPERATE","index_number":4,"trip_control_code":"Trip","operation_type":"Pulse_On"`, from + "dnp3 function_name=OPERATE target=point 4 value=Trip"},
		"dnp3 control, latch":     {"dnp3_control", there + `"function_code":"OPERATE","index_number":4,"trip_control_code":"Nul","operation_type":"Latch_On"`, from + "dnp3 function_name=OPERATE target=point 4 value=Latch On"},
		"dnp3 control, answer":    {"dnp3_control", back + `"function_code":"RESPONSE","index_number":4`, nothing},
		"s7, stop":                {"s7comm", there + `"rosctr_code":1,"rosctr_name":"Job-Request","pdu_reference":1,"function_code":"0x29","function_name":"PLC Stop"`, from + "s7comm function_code=41 function_name=PLC Stop"},
		"s7, start":               {"s7comm", there + `"rosctr_code":1,"function_code":"0x28","function_name":"PLC Control","subfunction_code":"P_PROGRAM"`, from + "s7comm function_code=40 function_name=PLC Control P_PROGRAM"},
		"s7, answer":              {"s7comm", back + `"rosctr_code":3,"function_code":"0x29","function_name":"PLC Stop"`, nothing},
		"s7, which module":        {"s7comm", there + `"rosctr_code":7,"function_code":"0x44","function_name":"Request: CPU Functions","subfunction_code":"0x01","subfunction_name":"Read SZL"`, from + "s7comm function_name=CPU Functions Read SZL"},
		"s7, module answers":      {"s7comm", back + `"rosctr_code":7,"function_code":"0x84","function_name":"Response: CPU Functions","subfunction_name":"Read SZL"`, nothing},
		"s7, no kind":             {"s7comm", there + `"function_code":"0x29"`, ""},
		"s7 plus, write":          {"s7comm_plus", there + `"version":3,"opcode":"0x31","opcode_name":"Request","function_code":"0x0542","function_name":"Set Multi Variables"`, from + "s7comm-plus function_code=1346 function_name=Set Multi Variables"},
		"s7 plus, answer":         {"s7comm_plus", back + `"opcode":"0x32","function_code":"0x0542"`, nothing},
		"cip, reset":              {"cip", there + `"direction":"request","cip_service_code":"0x05","cip_service":"Reset","class_id":"0x01","class_name":"Identity"`, from + "cip function_code=5 function_name=Reset object_class=1"},
		"cip, write":              {"cip", there + `"direction":"request","cip_service_code":"0x4d","cip_service":"unknown"`, from + "cip function_code=77 function_name=Write Data"},
		"cip, answer":             {"cip", back + `"direction":"response","cip_service_code":"0x05","cip_status_code":"0x00"`, nothing},
		"cip, close":              {"cip", there + `"direction":"request","cip_service_code":"0x4e","class_id":"0x06"`, from + "cip function_code=78 function_name=Forward Close object_class=6"},
		"cip identity":            {"cip_identity", back + `"vendor_id":1,"vendor_name":"Rockwell Automation/Allen-Bradley","device_type_name":"Communications Adapter","product_name":"1756-EN2T/D","revision":"11.2","serial_number":"0x1"`, "device_connect 10.20.0.10> protocol=enip vendor=Rockwell Automation/Allen-Bradley model=1756-EN2T/D firmware_version=11.2 device_type=Communications Adapter"},
		"bacnet, write":           {"bacnet", there + `"bvlc_function":"Original-Unicast-NPDU","pdu_type":"CONFIRMED_REQUEST","pdu_service":"write_property","invoke_id":1`, from + "bacnet function_code=15 function_name=write property"},
		"bacnet, add to a list":   {"bacnet", there + `"pdu_type":"CONFIRMED_REQUEST","pdu_service":"add_list_element"`, from + "bacnet function_name=add list element"},
		"bacnet, answer":          {"bacnet", back + `"pdu_type":"SIMPLE_ACK","pdu_service":"write_property"`, nothing},
		"bacnet, who is there":    {"bacnet", `"id.orig_h":"10.20.0.66","id.resp_h":"10.20.0.255","pdu_type":"UNCONFIRMED_REQUEST","pdu_service":"who_is"`, "protocol_message 10.20.0.66> protocol=bacnet function_code=8 function_name=who is broadcast=10.20.0.255"},
		"bacnet, write, .255":     {"bacnet", `"id.orig_h":"10.20.0.66","id.resp_h":"10.20.3.255","pdu_type":"CONFIRMED_REQUEST","pdu_service":"write_property"`, "protocol_message 10.20.0.66>10.20.3.255 protocol=bacnet function_code=15 function_name=write property"},
		"bacnet, multicast":       {"bacnet", `"id.orig_h":"fd00::66","id.resp_h":"ff05::bac0","pdu_type":"UNCONFIRMED_REQUEST","pdu_service":"who_is"`, "protocol_message fd00::66> protocol=bacnet function_code=8 function_name=who is broadcast=ff05::bac0"},
		"s7, stop, .255":          {"s7comm", `"id.orig_h":"10.20.0.66","id.resp_h":"10.20.3.255","id.resp_p":102,"rosctr_code":1,"function_code":"0x29","function_name":"PLC Stop"`, "protocol_message 10.20.0.66>10.20.3.255 protocol=s7comm function_code=41 function_name=PLC Stop"},
		"bacnet, time":            {"bacnet", there + `"pdu_type":"UNCONFIRMED_REQUEST","pdu_service":"time_synchronization"`, nothing},
		"opc ua, write":           {"opcua_binary", there + `"msg_type":"MSG","namespace_idx":0,"identifier":673,"identifier_str":"WriteRequest"`, from + "opcua function_code=673 function_name=Write payload=write_value"},
		"opc ua, write, one line": {"opcua_binary", ends + `"msg_type":"MSG","req_namespace_idx":0,"req_identifier":673,"req_identifier_str":"WriteRequest","res_namespace_idx":0,"res_identifier":676`, from + "opcua function_code=673 function_name=Write payload=write_value"},
		"opc ua, answer alone":    {"opcua_binary", ends + `"msg_type":"MSG","res_namespace_idx":0,"res_identifier":676`, nothing},
		"opc ua, publish":         {"opcua_binary", there + `"msg_type":"MSG","namespace_idx":0,"identifier":826`, nothing},
		"opc ua, hello":           {"opcua_binary", there + `"msg_type":"HEL"`, nothing},
		"dhcp":                    {"dhcp", `"ts":1798797600.0,"uids":["C1"],"client_addr":"10.1.0.50","server_addr":"10.1.0.1","mac":"a4:11:22:33:44:55","host_name":"anna-laptop","assigned_addr":"10.1.0.50","lease_time":3600.0,"msg_types":["REQUEST","ACK"]`, "device_connect 10.1.0.50> protocol=dhcp mac_address=a4:11:22:33:44:55 hostname=anna-laptop"},
		"dhcp, no address":        {"dhcp", `"mac":"a4:11:22:33:44:55","msg_types":["DISCOVER"]`, nothing},
		"dhcp, empty":             {"dhcp", `"ts":1`, ""},
		"no address in a command": {"s7comm", `"rosctr_code":1,"function_code":"0x29"`, ""},
	} {
		file := NewZeekCollector("", "").file(c.log + ".log")
		events, ok := file.read("{"+c.line+"}", zerolog.Nop())
		checkOrders(t, name, events, ok, c.want)
	}
}

// The second time of a device that came back at once must not be lost: only then
// do two devices use one address. A fight over an address must not flood.
func TestAddressThatGoesBackAndForthIsTold(t *testing.T) {
	arp := func(ip, mac string) string {
		return fmt.Sprintf(`{"event_type":"arp","arp":{"opcode":"reply","src_mac":"%s","src_ip":"%s"}}`, mac, ip)
	}
	c, got := NewSuricataCollector("eve.json", ""), []string{}
	for range 50 {
		for _, line := range []string{arp("10.0.0.1", "00:11:22:33:44:55"), arp("10.0.0.1", "00:11:22:33:44:66"), arp("10.0.0.2", "00:11:22:33:44:77")} {
			events, _ := c.read(line, zerolog.Nop())
			for _, e := range events {
				got = append(got, e.SourceIP+" "+e.Details["mac_address"].(string))
			}
		}
	}
	want := []string{"10.0.0.1 00:11:22:33:44:55", "10.0.0.1 00:11:22:33:44:66", "10.0.0.2 00:11:22:33:44:77", "10.0.0.1 00:11:22:33:44:55"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestSameOrderCountsOnce(t *testing.T) {
	c := NewSuricataCollector("eve.json", "")
	c.counters = &fileCounters{}
	n := 0
	for value := range 3 {
		for range 100 {
			events, _ := c.read(fmt.Sprintf(`{"event_type":"modbus","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","dest_port":502,"modbus":{"request":{"function_raw":6,"write":{"address":1,"data":%d}}}}`, value), zerolog.Nop())
			n += len(events)
		}
	}
	if n != 3 || c.state.repeats.Load() != 0 {
		t.Fatalf("%d events", n)
	}
	c.counters.mu.Lock()
	defer c.counters.mu.Unlock()
	if got := c.counters.summary.Skipped["suricata same_order_within_a_minute"]; got != 297 {
		t.Fatalf("%v", c.counters.summary.Skipped)
	}
}
