package collect

// Orders to controllers and the devices of a network, from Suricata and Zeek.
//
// Field names were taken from: Suricata 8.0.0 etc/schema.json, its loggers
// rust/src/{modbus/log,enip/logger,mqtt/logger,dhcp/logger}.rs and
// src/output-json-{dnp3,arp}.c; Zeek 8 scripts/base/protocols/{modbus,dnp3,dhcp};
// and the READMEs and main.zeek of the CISA parsers icsnpp-{modbus,dnp3,s7comm,
// enip,bacnet,opcua-binary}, which add more logs to Zeek.
//
// A control room asks for the same values many times a second. The same order to
// the same place is given to the checks once a minute, and the rest is counted.

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func init() {
	maps.Copy(suricataRecords, map[string]sensorRecord{
		"modbus": suricataModbus, "dnp3": suricataDNP3, "enip": suricataENIP, "mqtt": suricataMQTT, "arp": suricataARP, "dhcp": suricataDHCP,
	})
	maps.Copy(zeekLogs, map[string]sensorRecord{
		"modbus": zeekModbus, "dnp3": zeekDNP3, "dhcp": zeekDHCP,
		// With the CISA parsers:
		"modbus_detailed": zeekModbusDetailed, "modbus_mask_write_register": zeekModbusMask, "modbus_read_write_multiple_registers": zeekModbusReadWrite,
		"dnp3_control": zeekDNP3Control, "s7comm": zeekS7, "s7comm_plus": zeekS7Plus, "cip": zeekCIP, "cip_identity": zeekCIPIdentity,
		"bacnet": zeekBACnet, "opcua_binary": zeekOPCUA,
	})
}

const (
	sameOrderPause  = time.Minute
	maxShownWords   = 128 // one Modbus message writes at most 123 registers
	modbusPort      = 502
	dnp3Port        = 20000
	enipPort        = 44818
	mqttPort        = 1883
	opcuaNamespace0 = 0
)

// order is one message to a controller.
type order struct {
	protocol string
	code     int // -1: the record has no number
	name     string
	target   string // "register 100"
	value    string
	address  int // -1: none
	more     map[string]int
	refused  string
	payload  string // words that the checks of OPC UA and MQTT look for
}

var wordSpaces = strings.NewReplacer("_", " ", "-", " ")

func (s *sensorState) order(p sensorPair, o order) []*core.SecurityEvent {
	if !s.once(fmt.Sprint("order ", p.source, " ", p.dest, " ", o.protocol, " ", o.code, " ", o.name, " ", o.target, " ", o.value, " ", o.more, " ", o.refused, " ", o.payload), sameOrderPause) {
		s.repeats.Add(1)
		return nil
	}
	p.protocol = o.protocol
	event := p.event("protocol_message", core.SeverityInfo, o.protocol+" "+cmp.Or(o.name, "message")+" "+p.String(),
		"function_name", o.name, "target", o.target, "value", o.value, "refused", o.refused, "payload", o.payload, "direction", "request")
	if o.code >= 0 {
		event.Details["function_code"] = o.code
	}
	if o.address >= 0 {
		event.Details["address"] = o.address
	}
	for key, n := range o.more {
		event.Details[key] = n
	}
	if toEverybody(p.dest, o) { // no controller is its far end
		event.DestIP, event.Details["broadcast"] = "", p.dest
	}
	return []*core.SecurityEvent{event}
}

// toEverybody reports a question to a whole network. An address that ends in .255
// is an ordinary one in a larger network, so only the two questions count that
// are sent to all: BACnet Who-Is and List Identity. An order always has one end.
func toEverybody(address string, o order) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && (a.IsMulticast() || address == "255.255.255.255" ||
		strings.HasSuffix(address, ".255") && (o.protocol == "bacnet" && o.code == 8 || o.protocol == "enip"))
}

// device is what the network says about one address.
func (s *sensorState) device(ip, mac, protocol string, fields ...string) []*core.SecurityEvent {
	ip = ipOnly(ip)
	if ip == "" && mac == "" || ip == "0.0.0.0" || ip == "::" {
		return nil
	}
	// Two devices that use one address by turns are told apart at once, but not
	// for each of their messages.
	last, _ := s.holder.Get(ip)
	back := ip != "" && last != "" && mac != "" && last != mac
	if !s.once("device "+ip+" "+mac+" "+strings.Join(fields, " "), sameOrderPause) && !(back && s.once("back "+ip, 5*time.Second)) {
		s.repeats.Add(1)
		return nil
	}
	if ip != "" && mac != "" {
		s.holder.Add(ip, mac)
	}
	event := endpointEvent("device_connect", core.SeverityInfo, "device "+cmp.Or(ip, mac), append(fields, "device_id", cmp.Or(mac, ip), "mac_address", mac, "protocol", protocol)...)
	event.SourceIP = ip
	return []*core.SecurityEvent{event}
}

// clean keeps a name that a device gives itself short and printable.
func clean(text string) string { return core.PlainText(strings.TrimSpace(text), 120) }

// Modbus.

var modbusNames = map[int]string{1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers", 4: "Read Input Registers", 5: "Write Single Coil", 6: "Write Single Register",
	7: "Read Exception Status", 8: "Diagnostics", 11: "Get Comm Event Counter", 12: "Get Comm Event Log", 15: "Write Multiple Coils", 16: "Write Multiple Registers", 17: "Report Server ID",
	20: "Read File Record", 21: "Write File Record", 22: "Mask Write Register", 23: "Read Write Multiple Registers", 24: "Read FIFO Queue", 43: "Read Device Identification", 90: "Program Unity"}

// zeekModbusCodes turns the names in the logs of Zeek back into numbers, from
// scripts/base/protocols/modbus/consts.zeek.
var zeekModbusCodes = map[string]int{"READ_COILS": 1, "READ_DISCRETE_INPUTS": 2, "READ_HOLDING_REGISTERS": 3, "READ_INPUT_REGISTERS": 4, "WRITE_SINGLE_COIL": 5, "WRITE_SINGLE_REGISTER": 6,
	"READ_EXCEPTION_STATUS": 7, "DIAGNOSTICS": 8, "PROGRAM_484": 9, "POLL_484": 10, "GET_COMM_EVENT_COUNTER": 11, "GET_COMM_EVENT_LOG": 12, "PROGRAM_584_984": 13, "POLL_584_984": 14,
	"WRITE_MULTIPLE_COILS": 15, "WRITE_MULTIPLE_REGISTERS": 16, "REPORT_SLAVE_ID": 17, "PROGRAM_884_U84": 18, "RESET_COMM_LINK_884_U84": 19, "READ_FILE_RECORD": 20, "WRITE_FILE_RECORD": 21,
	"MASK_WRITE_REGISTER": 22, "READ_WRITE_MULTIPLE_REGISTERS": 23, "READ_FIFO_QUEUE": 24, "PROGRAM_CONCEPT": 40, "MULTIPLE_FUNCTION_CODES": 41, "ENCAP_INTERFACE_TRANSPORT": 43,
	"PROGRAM_UNITY": 90, "OBJECT_MESSAGING": 91, "FIRMWARE_REPLACEMENT": 125, "PROGRAM_584_984_2": 126, "REPORT_LOCAL_ADDRESS": 127}

func modbusOrder(code int) order {
	return order{protocol: "modbus", code: code, name: cmp.Or(modbusNames[code], "Function "+strconv.Itoa(code)), address: -1, more: map[string]int{}}
}

func (o *order) unit(r record, keys ...string) {
	for _, key := range keys {
		if n, ok := r.number(key); ok {
			o.more["unit_id"] = n
			return
		}
	}
}

// writes fills in where the order writes and what. Coils have addresses of their
// own, so their number stays in the text.
func (o *order) writes(address, quantity int, words []int, readable bool) {
	if o.code == 5 || o.code == 15 {
		o.target = fmt.Sprintf("coil %d", address)
	} else {
		o.target, o.address = fmt.Sprintf("register %d", address), address
	}
	if quantity > 0 {
		o.more["quantity"] = quantity
	}
	if !readable || len(words) > maxShownWords {
		return // the checks say that the value could not be read
	}
	parts := make([]string, len(words))
	for i, word := range words {
		parts[i] = strconv.Itoa(word)
	}
	o.value = strings.Join(parts, ", ")
}

// suricataBytes turns the text of Suricata back into size bytes. Its JSON writer
// gives valid UTF-8 as it is. In other data each byte from 128 up becomes \xNN.
func suricataBytes(text string, size int) ([]byte, bool) {
	if len(text) == size {
		return []byte(text), true
	}
	var out []byte
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+3 < len(text) && text[i+1] == 'x' {
			if n, err := strconv.ParseUint(text[i+2:i+4], 16, 8); err == nil && n >= 128 {
				out = append(out, byte(n))
				i += 3
				continue
			}
		}
		out = append(out, text[i])
	}
	return out, len(out) == size
}

func suricataModbus(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	m := r.at("modbus")
	if !ok || m == nil {
		return nil, false
	}
	asked := m.at("request")
	if asked == nil {
		return nil, true // an answer alone
	}
	code, ok := asked.number("function_raw")
	if !ok {
		return nil, false
	}
	p = p.towards(modbusPort)
	o := modbusOrder(code)
	o.unit(asked, "unit_id")
	o.refused = m.at("response", "exception").text("code")
	if w := asked.at("write"); w != nil {
		address, known := w.number("address")
		quantity, many := w.number("quantity")
		value, single := w.number("data")
		switch {
		case !known:
		case single:
			if code == 5 {
				value = min(value, 1) // "on" is 0xFF00
			}
			o.writes(address, 1, []int{value}, true)
		case many && code != 15:
			data, readable := suricataBytes(w.text("data"), 2*quantity)
			var words []int
			for i := 0; readable && i+1 < len(data); i += 2 {
				words = append(words, int(data[i])<<8|int(data[i+1]))
			}
			o.writes(address, quantity, words, readable)
		default: // many coils, or a mask
			o.writes(address, quantity, nil, false)
		}
	}
	return s.order(p, o), true
}

func zeekModbusCode(r record) (code int, answer, ok bool) {
	name := r.text("func")
	if name == "" {
		return 0, false, false
	}
	name, answer = strings.CutSuffix(name, "_EXCEPTION")
	if n, known := zeekModbusCodes[name]; known {
		return n, answer, true
	}
	n, err := strconv.Atoi(strings.TrimPrefix(name, "unknown-"))
	return n, answer, err == nil && n >= 0 && n < 256
}

func zeekModbus(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	code, answer, known := zeekModbusCode(r)
	if !ok || !known {
		return nil, false
	}
	if answer || r.text("pdu_type") == "RESP" {
		return nil, true
	}
	o := modbusOrder(code)
	o.unit(r, "unit")
	return s.order(p, o), true
}

func numbers(list []any) ([]int, bool) {
	out := make([]int, 0, len(list))
	for _, item := range list {
		v, ok := record{"v": item}.number("v")
		if !ok || v > 0xffff {
			return nil, false
		}
		out = append(out, v)
	}
	return out, len(out) > 0
}

func zeekModbusDetailed(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	code, _, known := zeekModbusCode(r)
	if !ok || !known {
		return nil, false
	}
	if code == 22 || code == 23 {
		return nil, true // these two have logs of their own, with more in them
	}
	values, _ := r["request_values"].([]any)
	address, hasAddress := r.number("address")
	o := modbusOrder(code)
	o.refused = r.text("exception_code")
	o.unit(r, "unit")
	if hasAddress && (code == 5 || code == 6 || code == 15 || code == 16) {
		words, readable := numbers(values)
		quantity, _ := r.number("quantity")
		o.writes(address, quantity, words, readable)
	}
	return s.order(p, o), true
}

// trueEnds are the sender and receiver of this one message. The CISA parsers
// write them beside the two ends of the connection.
func trueEnds(r record) (sensorPair, bool) {
	p, ok := zeekPair(r)
	if from, to := ipOnly(r.text("source_h")), ipOnly(r.text("destination_h")); from != "" && to != "" {
		p.source, p.dest = from, to
		p.sourcePort, _ = r.number("source_p")
		p.destPort, _ = r.number("destination_p")
		ok = p.valid()
	}
	return p, ok
}

func zeekModbusMask(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	address, known := r.number("address")
	if !ok || !known {
		return nil, false
	}
	if !strings.EqualFold(r.text("request_response"), "REQUEST") {
		return nil, true
	}
	o := modbusOrder(22)
	o.unit(r, "unit", "uint")
	o.writes(address, 1, nil, false)
	return s.order(p, o), true
}

func zeekModbusReadWrite(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	if !ok {
		return nil, false
	}
	address, known := r.number("write_start_address")
	if !strings.EqualFold(r.text("request_response"), "REQUEST") || !known {
		return nil, true
	}
	list, _ := r["write_registers"].([]any)
	words, readable := numbers(list)
	o := modbusOrder(23)
	o.unit(r, "unit", "uint") // the README of the parser has the second name
	o.writes(address, len(list), words, readable)
	return s.order(p, o), true
}

// DNP3. Only the questions of the master are orders: an outstation also speaks
// by itself, and then the ends would be turned around.

var dnp3Codes = map[string]int{"CONFIRM": 0, "READ": 1, "WRITE": 2, "SELECT": 3, "OPERATE": 4, "DIRECT_OPERATE": 5, "DIRECT_OPERATE_NR": 6, "IMMED_FREEZE": 7, "IMMED_FREEZE_NR": 8, "FREEZE_CLEAR": 9,
	"FREEZE_CLEAR_NR": 10, "FREEZE_AT_TIME": 11, "FREEZE_AT_TIME_NR": 12, "COLD_RESTART": 13, "WARM_RESTART": 14, "INITIALIZE_DATA": 15, "INITIALIZE_APPL": 16, "START_APPL": 17, "STOP_APPL": 18, "SAVE_CONFIG": 19,
	"ENABLE_UNSOLICITED": 20, "DISABLE_UNSOLICITED": 21, "ASSIGN_CLASS": 22, "DELAY_MEASURE": 23, "RECORD_CURRENT_TIME": 24, "OPEN_FILE": 25, "CLOSE_FILE": 26, "DELETE_FILE": 27, "GET_FILE_INFO": 28,
	"AUTHENTICATE_FILE": 29, "ABORT_FILE": 30, "ACTIVATE_CONFIG": 31, "AUTHENTICATE_REQ": 32, "AUTHENTICATE_REQ_NR": 33}

var dnp3Names = func() map[int]string {
	names := map[int]string{}
	for name, code := range dnp3Codes {
		names[code] = wordSpaces.Replace(name)
	}
	return names
}()

func dnp3Order(code int) order {
	return order{protocol: "dnp3", code: code, name: cmp.Or(dnp3Names[code], "FUNCTION "+strconv.Itoa(code)), address: -1}
}

func suricataDNP3(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	d := r.at("dnp3")
	if !ok || d == nil {
		return nil, false
	}
	if asked := d.at("request"); asked != nil {
		d = asked
	} else if d.text("type") != "request" {
		return nil, d.text("type") != "" || d.at("response") != nil
	}
	code, ok := d.at("application").number("function_code")
	if !ok {
		return nil, false
	}
	return s.order(p.towards(dnp3Port), dnp3Order(code)), true
}

func zeekDNP3(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	if !ok {
		return nil, false
	}
	asked := r.text("fc_request")
	if asked == "" {
		return nil, true // the outstation spoke by itself
	}
	code, known := dnp3Codes[asked]
	if !known {
		n, err := strconv.Atoi(strings.TrimPrefix(asked, "unknown-"))
		if err != nil {
			return nil, false
		}
		code = n
	}
	return s.order(p, dnp3Order(code)), true
}

// zeekDNP3Control says which switch was moved. The number of the order is in
// dnp3.log already, so it is left out here.
func zeekDNP3Control(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	if !ok || r.text("function_code") == "" {
		return nil, false
	}
	if said := r.text("function_code"); said == "RESPONSE" || said == "SELECT" {
		return nil, true
	}
	o := order{protocol: "dnp3", code: -1, name: wordSpaces.Replace(r.text("function_code")), address: -1, value: clean(cmp.Or(r.text("trip_control_code"), r.text("operation_type")))}
	if strings.EqualFold(o.value, "nul") {
		o.value = clean(wordSpaces.Replace(r.text("operation_type")))
	}
	if point, ok := r.number("index_number"); ok {
		o.target = fmt.Sprintf("point %d", point)
	}
	return s.order(p, o), true
}

// S7.

func hexNumber(text string) (int, bool) {
	n, err := strconv.ParseInt(text, 0, 32) // "0x1a"
	return int(n), err == nil && n >= 0
}

func zeekS7(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	kind, known := r.number("rosctr_code")
	if !ok || !known {
		return nil, false
	}
	name := r.text("function_name")
	o := order{protocol: "s7comm", code: -1, address: -1}
	switch kind {
	case 1: // a job for the controller
		code, known := hexNumber(r.text("function_code"))
		if !known {
			return nil, true
		}
		o.code, o.name = code, clean(name)
		if service := r.text("subfunction_code"); code == 0x28 && service != "" {
			o.name = clean(name + " " + service) // P_PROGRAM, _INSE, _DELE
		}
	case 7: // questions about the module, its clock, its blocks
		about, asked := strings.CutPrefix(name, "Request: ")
		if !asked {
			return nil, true
		}
		o.name = clean(about + " " + r.text("subfunction_name"))
	default:
		return nil, true // the answers
	}
	return s.order(p, o), true
}

func zeekS7Plus(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	if !ok || r.text("opcode") == "" {
		return nil, false
	}
	code, known := hexNumber(r.text("function_code"))
	if kind, _ := hexNumber(r.text("opcode")); kind != 0x31 || !known { // 0x31 is a request
		return nil, true
	}
	return s.order(p, order{protocol: "s7comm-plus", code: code, name: clean(r.text("function_name")), address: -1}), true
}

// EtherNet/IP and CIP.

// cipServices are the names that Suricata writes instead of numbers.
var cipServices = map[string]int{"Get Attributes All": 0x01, "Set Attributes All": 0x02, "Get Attribute List": 0x03, "Set Attribute List": 0x04, "Reset": 0x05, "Start": 0x06, "Stop": 0x07, "Create": 0x08, "Delete": 0x09,
	"Multiple Service Packet": 0x0a, "Apply Attributes": 0x0d, "Get Attributes Single": 0x0e, "Set Attributes Single": 0x10, "Find Next Object Instance": 0x11, "Restore": 0x15, "Save": 0x16, "No Forward Open": 0x17,
	"Get Member": 0x18, "Set Member": 0x19, "Insert Member": 0x1a, "Remove Member": 0x1b, "Group Sync": 0x1c, "Get Connection Point Member List": 0x1d, "Execute PCCC Service": 0x4b, "Read Data": 0x4c, "Write Data": 0x4d,
	"Read Write Modify Data": 0x4e, "Read Data Fragmented": 0x52, "Write Data Fragmented": 0x53, "Forward Open": 0x54}

// cipClasses are the objects whose orders mean something else than the usual.
var cipClasses = map[string]int{"Identity": 0x01, "Message Router": 0x02, "Assembly": 0x04, "Connection": 0x05, "Connection Manager": 0x06, "Parameter": 0x0f, "File": 0x37, "TCP/IP Interface": 0xf5, "Ethernet Link": 0xf6}

func cipOrder(service int, name string, class int, hasClass bool) order {
	o := order{protocol: "cip", code: service, name: clean(name), address: -1, more: map[string]int{}}
	if hasClass {
		o.more["object_class"] = class
		if class == 0x06 { // the Connection Manager gives these numbers another meaning
			o.name = map[int]string{0x4e: "Forward Close", 0x52: "Unconnected Send", 0x54: "Forward Open", 0x5b: "Large Forward Open"}[service]
		}
	}
	return o
}

func named(text string, names map[string]int) (int, bool) {
	if n, known := names[text]; known {
		return n, true
	}
	n, err := strconv.Atoi(strings.TrimPrefix(text, "unknown-"))
	return n, err == nil && n >= 0
}

const mostInOneCIP = 64

func suricataENIP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	e := r.at("enip")
	if !ok || e == nil {
		return nil, false
	}
	p = p.towards(enipPort)
	var events []*core.SecurityEvent
	if who := e.at("response", "identity"); who != nil {
		events = append(events, s.device(p.dest, "", "enip", "vendor", clean(named0(who.text("vendor_id"))), "model", clean(who.text("product_name")),
			"firmware_version", clean(who.text("revision")), "device_type", clean(named0(who.text("device_type"))))...)
	}
	asked := e.at("request")
	all := []record{asked.at("cip")}
	if many, ok := all[0]["multiple"].([]any); ok { // one packet with several orders
		all = nil
		for _, item := range many[:min(len(many), mostInOneCIP)] {
			one, _ := item.(map[string]any)
			all = append(all, record(one))
		}
	}
	for _, c := range all {
		if c.text("service") == "" {
			continue
		}
		service, known := named(c.text("service"), cipServices)
		if !known {
			continue
		}
		class, hasClass := named(c.text("class_name"), cipClasses)
		if !hasClass && c.text("class_name") != "" { // another class, which is not the connection manager
			class, hasClass = 0xffff, true
		}
		events = append(events, s.order(p, cipOrder(service, c.text("service"), class, hasClass))...)
	}
	if command := asked.text("command"); command == "ListIdentity" {
		events = append(events, s.order(p, order{protocol: "enip", code: -1, name: "List Identity", address: -1})...)
	}
	return events, true
}

// named0 leaves out "unknown-123", which is no name.
func named0(text string) string {
	if strings.HasPrefix(text, "unknown-") {
		return ""
	}
	return text
}

func zeekCIP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	service, known := hexNumber(r.text("cip_service_code"))
	if !ok || !known {
		return nil, false
	}
	if r.text("direction") != "request" {
		return nil, true
	}
	class, hasClass := hexNumber(r.text("class_id"))
	name := r.text("cip_service")
	for text, n := range cipServices {
		if n == service {
			name = text
		}
	}
	return s.order(p, cipOrder(service, name, class, hasClass)), true
}

func zeekCIPIdentity(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	if !ok {
		return nil, false
	}
	name := func(key string) string {
		if text := r.text(key); !strings.HasPrefix(strings.ToLower(text), "unknown") {
			return clean(text)
		}
		return ""
	}
	return s.device(p.source, "", "enip", "vendor", name("vendor_name"), "model", name("product_name"), "firmware_version", clean(r.text("revision")), "device_type", name("device_type_name")), true
}

// BACnet. The numbers of confirmed and unconfirmed services overlap. Only who_is
// is taken from the second list.
var bacnetServices = map[string]int{"atomic_read_file": 6, "atomic_write_file": 7, "create_object": 10, "delete_object": 11, "read_property": 12, "read_property_multiple": 14, "write_property": 15, "write_property_multiple": 16,
	"device_communication_control": 17, "reinitialize_device": 20, "read_range": 26}

func zeekBACnet(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	if !ok {
		return nil, false
	}
	service := strings.ToLower(strings.ReplaceAll(r.text("pdu_service"), " ", "_"))
	o := order{protocol: "bacnet", code: -1, name: clean(wordSpaces.Replace(service)), address: -1}
	switch {
	case service == "":
		return nil, true
	case r.text("pdu_type") == "CONFIRMED_REQUEST":
		if code, known := bacnetServices[service]; known {
			o.code = code
		}
	case r.text("pdu_type") == "UNCONFIRMED_REQUEST" && service == "who_is":
		o.code = 8
	default:
		return nil, true
	}
	return s.order(p, o), true
}

// OPC UA. The numbers are those of the binary requests in NodeIds.csv of the OPC
// Foundation. Nothing of this is visible when the connection is encrypted. A line
// holds a question and its answer, and older versions of the parser write one
// line for each.
var opcuaRequests = map[int][2]string{437: {"Register Server", "register_server"}, 488: {"Add Nodes", "add_nodes"}, 500: {"Delete Nodes", "delete_nodes"},
	631: {"Read", ""}, 673: {"Write", "write_value"}, 712: {"Call", "call_method"}}

func zeekOPCUA(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := trueEnds(r)
	if !ok || r.text("msg_type") == "" {
		return nil, false
	}
	kind, known := r.number("req_identifier")
	space, _ := r.number("req_namespace_idx")
	if !known {
		kind, known = r.number("identifier")
		space, _ = r.number("namespace_idx")
	}
	said := opcuaRequests[kind]
	if from, sure := r.yes("is_orig"); !known || space != opcuaNamespace0 || said[0] == "" || sure && !from {
		return nil, true
	}
	return s.order(p, order{protocol: "opcua", code: kind, name: said[0], payload: said[1], address: -1}), true
}

// MQTT. Suricata writes the password only when its owner turned that on. It is
// not read here, and neither are the messages. A program that asks for a part of
// the topics (homeassistant/#) is ordinary, so only the widest questions matter.
func suricataMQTT(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	m := r.at("mqtt")
	if !ok || m == nil {
		return nil, false
	}
	p = p.towards(mqttPort).towards(8883)
	if m.at("connect") != nil {
		return s.order(p, order{protocol: "mqtt", code: -1, name: "connect", address: -1}), true
	}
	list, _ := m.at("subscribe")["topics"].([]any)
	var topics []string
	for _, item := range list[:min(len(list), 32)] {
		one, _ := item.(map[string]any)
		topic := record(one).text("topic")
		if shared, ok := strings.CutPrefix(topic, "$share/"); ok {
			_, topic, _ = strings.Cut(shared, "/")
		}
		switch {
		case topic == "#", topic == "+/#", topic == "/#":
			topics = append(topics, topic)
		case strings.HasPrefix(topic, "$SYS"):
			topics = append(topics, "$SYS") // the same for $SYS/#
		}
	}
	if len(topics) == 0 {
		return nil, true
	}
	slices.Sort(topics)
	topics = slices.Compact(topics)
	return s.order(p, order{protocol: "mqtt", code: -1, name: "subscribe", address: -1, payload: "subscribe " + strings.Join(topics, " ")}), true
}

// Devices: who has which address.

func suricataARP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	a := r.at("arp")
	if a == nil || ipOnly(a.text("src_ip")) == "" || a.text("src_mac") == "" {
		return nil, false
	}
	if said := a.text("opcode"); said != "request" && said != "reply" {
		return nil, true
	}
	return s.device(a.text("src_ip"), a.text("src_mac"), ""), true
}

func suricataDHCP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	d := r.at("dhcp")
	if d == nil {
		return nil, false
	}
	if d.text("dhcp_type") != "ack" || d.text("client_mac") == "" {
		return nil, true
	}
	return s.device(d.text("assigned_ip"), d.text("client_mac"), "dhcp", "hostname", clean(d.text("hostname"))), true
}

func zeekDHCP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	if r.text("mac") == "" || r.text("assigned_addr") == "" {
		return nil, r.text("mac") != "" || len(r.list("msg_types")) > 0 // no address was given
	}
	return s.device(r.text("assigned_addr"), r.text("mac"), "dhcp", "hostname", clean(cmp.Or(r.text("host_name"), r.text("client_fqdn")))), true
}
