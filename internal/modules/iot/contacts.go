package iot

// Learns who talks to each controller, on which port and with which orders. A
// contact that nobody saw in the learning time is worth a look, and one that
// changes the process at once is worth an alarm.

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Talk is one partner of a controller on one port.
type Talk struct {
	Partner  string    `json:"partner"`
	Port     int       `json:"port,omitempty"`
	Protocol string    `json:"protocol,omitempty"`
	Codes    []string  `json:"codes,omitempty"` // function codes or orders
	Changes  bool      `json:"changes,omitempty"`
	First    time.Time `json:"first_seen"`
	Last     time.Time `json:"last_seen"`
	New      bool      `json:"new,omitempty"` // came after the learning time and nobody accepted it

	// FirstChange marks a learned partner whose first change came later.
	FirstChange bool          `json:"first_change,omitempty"`
	Told        time.Time     `json:"told,omitzero"`
	ToldAs      core.Severity `json:"told_as,omitempty"`
}

type contactResult int

const (
	contactUnjudged contactResult = iota // nothing is learned for it
	contactLearning
	contactKnown
	contactKnownNewOrder // a known partner with an order that it never gave before
	contactNew
)

const maxCodes = 64

// Ports that controllers use and hardly anything else. They count only when
// nobody looked into the connection.
var plantPorts = map[int]string{102: "iso-tsap", 502: "modbus", 2404: "iec104", 4840: "opcua", 18245: "ge-srtp", 20000: "dnp3",
	34962: "profinet", 34963: "profinet", 34964: "profinet", 44818: "enip", 47808: "bacnet"}

var (
	plantWords = regexp.MustCompile(`(^|,)(iso-tsap|modbus|dnp|s7|cip|enip|ethernet/?ip|opcua|opc|bacnet|iec|iccp|mms|goose|profinet|fins|melsec|slmp|codesys|umas|ge.?srtp|hart|omron|pccc|roc|tristation|synchrophasor)`)
	// The first always change something, "Read/Write Multiple Registers" too. The
	// second do so unless the order only reads. Unknown words are not called a change.
	changeWords = regexp.MustCompile(`(?i)(^|[^a-z])(write|force|operate|override|download|erase|delete|reset|restart|stop|halt|reinitialize|trip|select[\s_-]execute)([^a-z]|$)|C_(SC|DC|SE|RC|BO)_`)
	maybeWords  = regexp.MustCompile(`(?i)(^|[^a-z])(set|start|run|open|close|clear|program|insert|command|execute)([^a-z]|$)`)
	readWords   = regexp.MustCompile(`(?i)(^|[^a-z])(read|get|list|browse|poll|status|interrogat\w*|subscribe|who.?is|i.?am|identif\w*)([^a-z]|$)`)
)

func (w *deviceWatch) learning(d *SeenDevice) bool {
	return w.learn > 0 && !d.LearnSince.IsZero() && w.now().Sub(d.LearnSince) < w.learn
}

// changesCode says whether a function code changes something in the controller.
func changesCode(protocol string, code int) (changes, known bool) {
	switch {
	case strings.HasPrefix(protocol, "modbus"):
		return slices.Contains([]int{5, 6, 8, 15, 16, 21, 22, 23, 90}, code), code != 0
	case strings.HasPrefix(protocol, "dnp"):
		return slices.Contains([]int{2, 3, 4, 5, 6, 13, 14, 15, 16, 17, 18, 19, 21, 25, 27, 31}, code), true
	case protocol == "bacnet":
		return slices.Contains([]int{7, 10, 11, 15, 16, 17, 20}, code), code != 0
	case isS7(protocol): // "Start Upload" reads the program; a word would call it a change
		return false, slices.Contains([]int{0x04, 0x1d, 0x1e, 0x1f, 0xf0, 0x054c}, code)
	}
	return false, false
}

// orderReads is true for a number that is known to change nothing.
func orderReads(event *core.SecurityEvent) bool {
	protocol := strings.ToLower(getStringDetail(event, "protocol"))
	number, given := codeOf(event, protocol)
	changes, known := changesCode(protocol, number)
	return given && known && !changes
}

// orderOf names the order in an event and says whether it changes the process.
func orderOf(event *core.SecurityEvent) (code string, changes bool) {
	protocol := strings.ToLower(getStringDetail(event, "protocol"))
	number, given := codeOf(event, protocol)
	words, _ := core.ScanText(cmp.Or(getStringDetail(event, "command"), getStringDetail(event, "function_name")), core.ShortText)
	if given {
		code = strconv.Itoa(number)
		if isS7(protocol) || isCIP(protocol) || isIEC104(protocol) {
			if _, _, known := plantOrder(event, protocol); known {
				return code, true
			}
		}
		if change, known := changesCode(protocol, number); known {
			return code, change
		}
	}
	if code == "" {
		code = strings.ToLower(core.PlainText(words, 48))
	}
	return code, changeWords.MatchString(words) || maybeWords.MatchString(words) && !readWords.MatchString(words)
}

// noteContact adds both ends of a connection or an order to the list and judges
// the contact when the far end is a controller. Only what is more serious than
// told is reported, because another alert said the rest already.
func (s *Shield) noteContact(event *core.SecurityEvent, told core.Severity) contactResult {
	w := s.seen
	order := event.Type != "network_connection" && event.Type != "network_flow" && event.Type != "iot_network"
	if w == nil || !order && !answered(event) {
		return contactUnjudged
	}
	protocol := strings.ToLower(getStringDetail(event, "protocol"))
	port := getIntDetail(event, "dest_port")
	if !order { // the protocol of a connection is tcp; what it carries has another name
		protocol = cmp.Or(strings.ToLower(getStringDetail(event, "application")), plantPorts[port], protocol)
	}
	from := flowEnd{normalizeIP(event.SourceIP), strings.ToLower(getStringDetail(event, "src_zone"))}
	to := flowEnd{normalizeIP(event.DestIP), strings.ToLower(getStringDetail(event, "dst_zone"))}
	source := sourceName(event)
	carried := protocol
	if carried == "tcp" || carried == "udp" {
		carried = ""
	}

	w.mu.Lock()
	if s.inside(from.address) {
		w.note(deviceFacts{ip: from.address, source: source, protocol: carried})
	}
	target := deviceFacts{source: source, protocol: carried}
	if s.inside(to.address) {
		target.ip = to.address
	}
	if order {
		target.name, target.kind = getStringDetail(event, "device_id"), getStringDetail(event, "device_type")
	}
	device, _, _ := w.note(target)
	if device == nil || w.learn == 0 || from.address == "" ||
		!(inZones(to.zone, plantZones) || plantWords.MatchString(protocol)) {
		w.mu.Unlock()
		return contactUnjudged
	}
	if to.address != "" && !slices.Contains(device.Judged, to.address) && slices.Contains(device.IPs, to.address) {
		device.Judged, w.changed = append(device.Judged, to.address), true
	}
	code, changes := "", false
	if order {
		code, changes = orderOf(event)
	}
	allowed := anyFlow(s.allowedFlows, from, to, port)
	result, severity, what := w.contact(device, from.address, port, protocol, code, changes, allowed)
	if result == contactNew && severity == core.SeverityLow && from.zone != "" && from.zone != to.zone && !inZones(from.zone, plantZones) && !inZones(from.zone, engineeringZones) {
		severity = core.SeverityMedium
	}
	report := result == contactNew && severity > told && w.tell(device, from.address, port, severity)
	name := cmp.Or(device.Name, to.address)
	days := int(w.learn / (24 * time.Hour))
	w.mu.Unlock()

	if report {
		place := ""
		if from.zone != "" {
			place = " from the zone " + from.zone
		}
		detail := "It has only talked so far."
		if changes {
			detail = fmt.Sprintf("Its order %q changes the controller.", core.PlainText(cmp.Or(getStringDetail(event, "command"), getStringDetail(event, "function_name"), code), 80))
		}
		on := protocol
		if port > 0 {
			on = fmt.Sprintf("%s, port %d", protocol, port)
		}
		observed := *event
		observed.ObservationOnly = true // it may be a visit for maintenance
		s.raiseEach(&observed, severity, what,
			fmt.Sprintf("%s%s and %s (%s) did not do this in the %d days in which 1-SEC learned who talks to this controller. %s If it is planned: 1sec devices accept %s %s. MITRE ATT&CK T0886, T1692.001.",
				from.address, place, name, on, days, detail, cmp.Or(to.address, name), from.address),
			"ot_new_contact", from.address+" "+what, cmp.Or(to.address, name), "controllers")
	}
	return result
}

// contact compares with what was learned. The caller holds the lock.
func (w *deviceWatch) contact(d *SeenDevice, partner string, port int, protocol, code string, changes, allowed bool) (contactResult, core.Severity, string) {
	now := w.now()
	if d.LearnSince.IsZero() {
		d.LearnSince, w.changed = now, true
	}
	learning := w.learning(d)
	var talk *Talk
	partnerKnown, partnerChanges := false, false
	for _, t := range d.Talks {
		if t.Partner != partner {
			continue
		}
		if t.Port == port {
			talk = t
		}
		partnerKnown = partnerKnown || !t.New
		partnerChanges = partnerChanges || t.Changes && !t.New && !t.FirstChange
	}
	if talk == nil {
		if len(d.Talks) >= maxTalks || w.talks >= maxAllTalks {
			w.talkFull++ // still judged, as a new one
			talk = &Talk{Partner: partner}
		} else {
			talk = &Talk{Partner: partner, Port: port, First: now}
			d.Talks = append(d.Talks, talk)
			w.talks++
		}
		talk.New = !learning && !allowed
		w.changed = true
	}
	if setText(&talk.Protocol, protocol) {
		w.changed = true
	}
	talk.Last, w.moved = now, true
	known := contactKnown
	if code != "" && !slices.Contains(talk.Codes, code) {
		known = contactKnownNewOrder
		if len(talk.Codes) < maxCodes {
			talk.Codes, w.changed = append(talk.Codes, code), true
		}
	}
	if changes && !talk.Changes {
		talk.Changes, w.changed = true, true
		talk.FirstChange = !learning && !allowed && !talk.New && !partnerChanges
	}
	switch {
	case allowed:
		return known, 0, ""
	case learning && !talk.New && !talk.FirstChange:
		return contactLearning, 0, ""
	case talk.New && changes && !partnerKnown:
		return contactNew, core.SeverityHigh, "A New Partner Changes A Controller"
	case talk.New && changes:
		return contactNew, core.SeverityMedium, "A Known Partner Changes A Controller In A New Way"
	case talk.New:
		return contactNew, core.SeverityLow, "A New Partner Talks To A Controller"
	case talk.FirstChange && changes:
		return contactNew, core.SeverityMedium, "A Partner That Only Read Now Changes A Controller"
	}
	return known, 0, ""
}

// tell is true when this contact should be reported now: once, again when it
// gets more serious, and daily or weekly while nobody accepts it.
func (w *deviceWatch) tell(d *SeenDevice, partner string, port int, severity core.Severity) bool {
	for _, t := range d.Talks {
		if t.Partner != partner || t.Port != port {
			continue
		}
		wait := 7 * 24 * time.Hour
		if severity >= core.SeverityHigh {
			wait = 24 * time.Hour
		}
		if !t.Told.IsZero() && severity <= t.ToldAs && w.now().Sub(t.Told) < wait {
			return false
		}
		t.Told, t.ToldAs, w.changed = w.now(), severity, true
		return true
	}
	// The list of this device is full. Somebody may have filled it on purpose.
	return severity >= core.SeverityHigh || w.talkFull%1000 == 1
}

// AcceptContact makes new contacts of a device part of what is normal. Without a
// partner it accepts all of them.
func (s *Shield) AcceptContact(device, partner string) (int, error) {
	return s.changeContacts(device, partner, func(w *deviceWatch, d *SeenDevice, mine func(*Talk) bool) int {
		n := 0
		for _, t := range d.Talks {
			if mine(t) && (t.New || t.FirstChange) {
				t.New, t.FirstChange, t.Told, t.ToldAs = false, false, time.Time{}, 0
				n++
			}
		}
		return n
	})
}

// ForgetContact takes a partner out of what is normal. If it comes again, it is
// new. Without a partner the whole device leaves the list.
func (s *Shield) ForgetContact(device, partner string) (int, error) {
	return s.changeContacts(device, partner, func(w *deviceWatch, d *SeenDevice, mine func(*Talk) bool) int {
		if partner == "" {
			w.drop(func(other *SeenDevice) bool { return other == d })
			return 1
		}
		before := len(d.Talks)
		d.Talks = slices.DeleteFunc(d.Talks, mine)
		w.talks -= before - len(d.Talks)
		return before - len(d.Talks)
	})
}

func (s *Shield) changeContacts(device, partner string, change func(*deviceWatch, *SeenDevice, func(*Talk) bool) int) (int, error) {
	w := s.seen
	if w == nil {
		return 0, ErrNoDeviceList
	}
	address := ""
	if partner != "" {
		if address = normalizeIP(partner); address == "" {
			return 0, fmt.Errorf("the partner must be an IP address")
		}
	}
	w.mu.Lock()
	d := w.find(device)
	if d == nil {
		w.mu.Unlock()
		return 0, ErrDeviceUnknown
	}
	n := change(w, d, func(t *Talk) bool { return address == "" || t.Partner == address })
	w.changed = w.changed || n > 0
	w.mu.Unlock()
	return n, w.save(true)
}
