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

	loose   bool // it found no room in the list
	crowded bool // one of many that nobody accepted
}

type contactResult int

const (
	contactUnjudged contactResult = iota // nothing is learned for it
	contactLearning
	contactKnown
	contactKnownNewOrder // a known partner with an order that it never gave before
	contactNew
)

const (
	maxCodes     = 64
	maxCodeBytes = 400 // of one contact, for the size of the saved list
	// DynamicPorts is the first of the ports that Windows RPC, OPC Classic and
	// others pick anew each time (RFC 6335). In the list it stands for all of them.
	DynamicPorts = 49152
	// Room that learning leaves free, so that a full list still takes a stranger.
	spareTalks    = 16
	spareAllTalks = 10_000
)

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
	defer s.tellFull() // after the lock is gone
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
		w.note(deviceFacts{ip: from.address, source: source, protocol: carried, spoke: true})
	}
	target := deviceFacts{source: source, protocol: carried, spoke: !order && spoke(event)}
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
	talk, result, severity, what := w.contact(device, from.address, min(port, DynamicPorts), protocol, code, changes, allowed)
	if result == contactNew && severity == core.SeverityLow && from.zone != "" && from.zone != to.zone && !inZones(from.zone, plantZones) && !inZones(from.zone, engineeringZones) {
		severity = core.SeverityMedium
	}
	report := result == contactNew && severity > told && w.tell(device, talk, severity)
	saved := device.Name
	name := cmp.Or(saved, to.address)
	days, crowded := int(w.learn/(24*time.Hour)), talk.crowded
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
		// One stranger at many controllers is one sum, many strangers at one controller too.
		key, where := from.address+" "+what, cmp.Or(to.address, name)
		if crowded {
			key, where = "to "+where+" "+severity.String(), from.address
		}
		if port > 0 {
			where += fmt.Sprintf(" port %d", port)
		}
		observed := *event
		observed.ObservationOnly = true // it may be a visit for maintenance
		s.raiseEach(observed.WithNames("host", saved), severity, what,
			fmt.Sprintf("%s%s and %s (%s) did not do this in the %d days in which 1-SEC learned who talks to this controller. %s If it is planned: 1sec devices accept %s %s. MITRE ATT&CK T0886, T1692.001.",
				from.address, place, name, on, days, detail, cmp.Or(to.address, name), from.address),
			"ot_new_contact", key, where, "contacts")
	}
	return result
}

// contact compares with what was learned. The caller holds the lock.
func (w *deviceWatch) contact(d *SeenDevice, partner string, port int, protocol, code string, changes, allowed bool) (*Talk, contactResult, core.Severity, string) {
	now := w.now()
	if d.LearnSince.IsZero() || d.LearnSince.After(now) { // the clock can have been wrong
		d.LearnSince, w.changed = now, true
	}
	learning := w.learning(d)
	var talk *Talk
	partnerKnown, partnerChanges, waiting := false, false, 0
	for _, t := range d.Talks {
		if t.New {
			waiting++
		}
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
		talk = &Talk{Partner: partner, Port: port, First: now, New: !learning && !allowed}
		talk.crowded = waiting >= spareTalks
		w.addTalk(d, talk)
	}
	if setText(&talk.Protocol, protocol) {
		w.changed = true
	}
	talk.Last, w.moved = now, true
	known := contactKnown
	if code != "" && !slices.Contains(talk.Codes, code) {
		known = contactKnownNewOrder
		if len(talk.Codes) < maxCodes && len(strings.Join(talk.Codes, ""))+len(code) <= maxCodeBytes {
			talk.Codes, w.changed = append(talk.Codes, code), true
		}
	}
	if changes && !talk.Changes {
		talk.Changes, w.changed = true, true
		talk.FirstChange = !learning && !allowed && !talk.New && !partnerChanges
	}
	switch {
	case allowed:
		return talk, known, 0, ""
	case learning && !talk.New && !talk.FirstChange:
		return talk, contactLearning, 0, ""
	case talk.New && changes && !partnerKnown:
		return talk, contactNew, core.SeverityHigh, "A New Partner Changes A Controller"
	case talk.New && changes:
		return talk, contactNew, core.SeverityMedium, "A Known Partner Changes A Controller In A New Way"
	case talk.New:
		return talk, contactNew, core.SeverityLow, "A New Partner Talks To A Controller"
	case talk.FirstChange && changes:
		return talk, contactNew, core.SeverityMedium, "A Partner That Only Read Now Changes A Controller"
	}
	return talk, known, 0, ""
}

// addTalk puts a contact into the list of the device. When the list is full, the
// contact that nobody accepted and that was quiet the longest leaves it. What was
// learned or accepted stays.
func (w *deviceWatch) addTalk(d *SeenDevice, talk *Talk) {
	w.changed = true
	most, all := maxTalks, maxAllTalks
	if !talk.New {
		most, all = most-spareTalks, all-spareAllTalks
	}
	if len(d.Talks) >= most || w.talks >= all {
		w.talkFull++
		talk.loose = true // still judged, as a new one
		if !talk.New {
			return
		}
		oldest := -1
		for i, t := range d.Talks {
			if t.New && (oldest < 0 || t.Last.Before(d.Talks[oldest].Last)) {
				oldest = i
			}
		}
		if told, ok := w.toldBefore.Get(contactKey{d, flowKey{talk.Partner, talk.Port}}); ok {
			talk.Told, talk.ToldAs = told.at, told.as
		}
		if oldest < 0 {
			return
		}
		gone := d.Talks[oldest]
		w.toldBefore.Add(contactKey{d, flowKey{gone.Partner, gone.Port}}, toldOnce{gone.Told, gone.ToldAs})
		d.Talks = slices.Delete(d.Talks, oldest, oldest+1)
		w.talks--
		talk.loose = false
	}
	d.Talks = append(d.Talks, talk)
	w.talks++
}

type contactKey struct {
	device *SeenDevice
	flowKey
}

type toldOnce struct {
	at time.Time
	as core.Severity
}

// tell is true when this contact should be reported now: once, again when it
// gets more serious, and daily or weekly while nobody accepts it.
func (w *deviceWatch) tell(d *SeenDevice, t *Talk, severity core.Severity) bool {
	wait := 7 * 24 * time.Hour
	if severity >= core.SeverityHigh {
		wait = 24 * time.Hour
	}
	if !t.Told.IsZero() && severity <= t.ToldAs && w.now().Sub(t.Told) < wait {
		return false
	}
	t.Told, t.ToldAs, w.changed = w.now(), severity, true
	if t.loose {
		w.toldBefore.Add(contactKey{d, flowKey{t.Partner, t.Port}}, toldOnce{t.Told, t.ToldAs})
	}
	return true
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
