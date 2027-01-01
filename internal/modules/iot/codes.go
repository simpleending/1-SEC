package iot

// Orders of S7, CIP (EtherNet/IP) and IEC 60870-5-104 by their numbers. Siemens
// does not publish S7, so its numbers are those of the public CISA parser
// (github.com/cisagov/icsnpp-s7comm, scripts/consts.zeek). CIP: Wireshark
// epan/dissectors/packet-cip.h for the common and Connection Manager services,
// Rockwell 1756-PM020 for tags. IEC 104: P. Matousek, Description and analysis
// of IEC 104 protocol, 2017, appendix.
//
// A number that is not here gives no alert. 1sec devices show lists it.

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

type knownOrder struct {
	name     string
	severity core.Severity
	rare     bool // planned work now and then, never routine: also reported from a known partner, the first time
}

var s7Orders = map[int]knownOrder{
	0x05: {"Write Variable", core.SeverityMedium, false},
	0x1a: {"Request Download", core.SeverityHigh, true}, // the next two belong to it
	0x1b: {"Download Block", core.SeverityHigh, true},
	0x1c: {"Download Ended", core.SeverityHigh, true},
	0x28: {"PLC Control", core.SeverityHigh, true}, // start, insert or delete a block
	0x29: {"PLC Stop", core.SeverityCritical, false},

	0x04ca: {"Create Object", core.SeverityMedium, false}, // from here S7comm-plus
	0x04d4: {"Delete Object", core.SeverityMedium, false},
	0x04f2: {"Set Variable", core.SeverityMedium, false},
	0x0542: {"Set Multi Variables", core.SeverityMedium, false},
}

var iecOrders = map[int]knownOrder{
	45: {"single command", core.SeverityHigh, false}, 46: {"double command", core.SeverityHigh, false}, 47: {"regulating step command", core.SeverityHigh, false},
	48: {"setpoint, normalized", core.SeverityHigh, false}, 49: {"setpoint, scaled", core.SeverityHigh, false}, 50: {"setpoint, floating point", core.SeverityHigh, false}, 51: {"bitstring", core.SeverityHigh, false},
	105: {"reset process", core.SeverityCritical, false},
	110: {"parameter, normalized", core.SeverityMedium, false}, 111: {"parameter, scaled", core.SeverityMedium, false}, 112: {"parameter, floating point", core.SeverityMedium, false}, 113: {"parameter activation", core.SeverityMedium, false},
}

const (
	cipIdentity          = 0x01
	cipConnectionManager = 0x06
)

func cipOrder(service, class int, hasClass bool) (knownOrder, bool) {
	if hasClass && class == cipConnectionManager {
		return knownOrder{}, false // it opens, closes and carries connections with the numbers of the tag orders
	}
	switch service {
	case 0x02, 0x04, 0x10:
		return knownOrder{"Set Attribute", core.SeverityMedium, false}, true
	case 0x05:
		switch {
		case !hasClass:
			return knownOrder{"Reset (the object is not known)", core.SeverityHigh, true}, true
		case class == cipIdentity:
			return knownOrder{"Reset of the device", core.SeverityCritical, false}, true
		}
		return knownOrder{"Reset of an object", core.SeverityMedium, true}, true
	case 0x07:
		return knownOrder{"Stop", core.SeverityHigh, true}, true
	case 0x09:
		return knownOrder{"Delete", core.SeverityMedium, true}, true
	case 0x4d, 0x53:
		return knownOrder{"Write Tag", core.SeverityMedium, false}, true
	case 0x4e:
		return knownOrder{"Read Modify Write Tag", core.SeverityMedium, false}, true
	}
	return knownOrder{}, false
}

func isS7(protocol string) bool {
	return protocol == "s7" || strings.HasPrefix(protocol, "s7comm")
}

func isCIP(protocol string) bool {
	return protocol == "cip" || protocol == "enip" || protocol == "ethernet/ip" || protocol == "ethernetip"
}

func isIEC104(protocol string) bool {
	return protocol == "iec104" || protocol == "iec-104" || protocol == "iec 104" || strings.HasSuffix(protocol, "60870-5-104")
}

// codeOf gives the number of the order. Tools name it in different ways.
func codeOf(event *core.SecurityEvent, protocol string) (int, bool) {
	if event.Details["function_code"] == nil && isIEC104(protocol) {
		return getIntDetail(event, "type_id"), event.Details["type_id"] != nil
	}
	return getIntDetail(event, "function_code"), event.Details["function_code"] != nil
}

// plantOrder finds the order of an event in the lists above.
func plantOrder(event *core.SecurityEvent, protocol string) (order knownOrder, code int, known bool) {
	code, given := codeOf(event, protocol)
	if !given {
		return order, 0, false
	}
	switch {
	case isS7(protocol):
		order, known = s7Orders[code]
	case isCIP(protocol):
		order, known = cipOrder(code, getIntDetail(event, "object_class"), event.Details["object_class"] != nil)
	case isIEC104(protocol):
		if code >= 58 && code <= 64 {
			code -= 13 // the same order with a time
		}
		order, known = iecOrders[code]
	}
	return order, code, known
}

func inspectPlantOrder(event *core.SecurityEvent, protocol string) []ProtoFinding {
	order, code, known := plantOrder(event, protocol)
	if !known {
		return nil
	}
	if isS7(protocol) && (code == 0x1b || code == 0x1c) {
		code = 0x1a // one download
	}
	name, alert := "S7", "s7_control_command"
	switch {
	case isCIP(protocol):
		name, alert = "CIP", "cip_control_command"
	case isIEC104(protocol):
		name, alert = "IEC 104", "iec104_control_command"
	}
	more := ""
	if said := cmp.Or(getStringDetail(event, "command"), getStringDetail(event, "function_name")); said != "" {
		more = fmt.Sprintf(", %q in the record", core.PlainText(said, 80))
	}
	if class := getIntDetail(event, "object_class"); class > 0 {
		more += fmt.Sprintf(", object class %d", class)
	}
	return []ProtoFinding{{
		Title:       name + " Control Command",
		Description: fmt.Sprintf("%s order %d (%s%s) for %s. MITRE ATT&CK T1692.001.", name, code, order.name, more, cmp.Or(event.DestIP, getStringDetail(event, "device_id"), "an unnamed controller")),
		Severity:    order.severity,
		AlertType:   alert,
		Code:        code,
		Rare:        order.rare,
	}}
}

// isAnswer is a message that the controller sent back. An answer often has the
// number of the order. In IEC 104 the cause of the message tells them apart.
func isAnswer(event *core.SecurityEvent, protocol string) bool {
	if direction := strings.ToLower(getStringDetail(event, "direction")); direction == "response" || direction == "reply" || direction == "answer" {
		return true
	}
	if isIEC104(protocol) && event.Details["cause"] != nil {
		switch getIntDetail(event, "cause") & 0x3f { // the two bits above it are flags
		case 6, 8: // activation, deactivation
			return false
		}
		return true
	}
	return false
}
