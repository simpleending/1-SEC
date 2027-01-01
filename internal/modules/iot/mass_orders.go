package iot

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Orders that reach many places one after another. One order can be ordinary
// work; the number of places in a short time is what gives an attack away.

const (
	stationWindow = time.Minute
	manyStations  = 5  // stations switched by one sender within the window
	mostStations  = 20 // a wave across a whole grid
	eraseWindow   = 30 * time.Minute
	manyErased    = 3 // devices whose firmware one sender erased within the window
)

var (
	// The single and double commands of IEC 60870-5, with and without time. Step
	// commands move voltage regulators, which automation does all day.
	switchingASDU = regexp.MustCompile(`(?i)\bC_(SC|DC)_\w+|\b(single|double) command\b`)
	// Words for operating a switch in DNP3, IEC 61850 and the screens of control systems.
	switchingWords = regexp.MustCompile(`(?i)\b(open|close|trip|reclose|de.?energi[sz]e|energi[sz]e|operate|direct operate|select execute|select operate|crob|control relay|switch (on|off)|write (single |multiple )?coils?|oper)\b|\b(XCBR|XSWI|CSWI)\d*\b`)
	notSwitching   = regexp.MustCompile(`(?i)\b(read|status|poll|interrogat\w*|report|get|subscribe|integrity|analog|set.?point|C_IC_\w+|C_RD_\w+|C_CS_\w+|C_SE_\w+|C_RC_\w+)\b`)
)

// switches reports an order that opens or closes a part of the power grid, or a
// switch or valve named in the order.
func switches(event *core.SecurityEvent, protocol, command, target string) bool {
	text := strings.NewReplacer("-", " ", ".", " ").Replace(command + " " + getStringDetail(event, "function_name"))
	spaced := strings.ReplaceAll(text, "_", " ")
	if switchingASDU.MatchString(text) {
		return true
	}
	if notSwitching.MatchString(spaced) || notSwitching.MatchString(text) {
		return false
	}
	code := cmp.Or(getIntDetail(event, "type_id"), getIntDetail(event, "function_code"))
	grid := false
	switch {
	case strings.Contains(protocol, "104") || strings.Contains(protocol, "101"):
		grid = true
		if code == 45 || code == 46 || code == 58 || code == 59 {
			return true
		}
	case strings.HasPrefix(protocol, "dnp"):
		grid = true
		if code >= 3 && code <= 6 {
			return true
		}
	case strings.Contains(protocol, "61850") || protocol == "goose" || protocol == "mms" || protocol == "iccp" || strings.Contains(protocol, "tase"):
		grid = true
	case strings.HasPrefix(protocol, "modbus"):
		if (code == 5 || code == 15) && spaced == " " {
			spaced = "write coil"
		}
	}
	words := spaced + " " + strings.ReplaceAll(target+" "+getStringDetail(event, "device_type"), "_", " ")
	return switchingWords.MatchString(spaced) && (grid || switchGear.MatchString(words))
}

// stationOf names the place an order goes to, not the single switch in it.
func stationOf(event *core.SecurityEvent) string {
	return cmp.Or(getStringDetail(event, "substation"), getStringDetail(event, "station"), getStringDetail(event, "station_id"),
		getStringDetail(event, "site"), event.DestIP, getStringDetail(event, "common_address"), getStringDetail(event, "device_id"))
}

// reach counts the different places one sender reached within a window.
func (w *plantWatch) reach(key, place string, window time.Duration, limit int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	places, ok := w.reached.Get(key)
	if !ok {
		places = map[string]time.Time{}
		w.reached.Add(key, places)
	}
	for name, at := range places {
		if time.Since(at) >= window {
			delete(places, name)
		}
	}
	if _, again := places[place]; again || len(places) < limit {
		places[place] = time.Now()
	}
	return len(places)
}

// checkStationSwitching reports one sender that opens or closes switches in many
// stations within seconds, also when that sender is the control centre.
func (s *Shield) checkStationSwitching(event *core.SecurityEvent) {
	protocol := strings.ToLower(getStringDetail(event, "protocol"))
	command, _ := core.ScanText(getStringDetail(event, "command"), core.ShortText)
	target := getStringDetail(event, "target")
	sender := cmp.Or(event.SourceIP, getStringDetail(event, "operator"))
	station := stationOf(event)
	if sender == "" || station == "" || !switches(event, protocol, command, target) {
		return
	}
	count := s.plant.reach("switch "+sender, station, stationWindow, mostStations)
	severity := core.SeverityHigh
	switch {
	case count < manyStations:
		return
	case count >= mostStations:
		severity = core.SeverityCritical
	}
	if !s.plant.once("stations " + sender + " " + severity.String()) {
		return
	}
	observed := *event
	observed.ObservationOnly = true // it is often the control centre itself
	s.raiseAlert(&observed, severity,
		"Switching Orders To Many Stations At Once",
		fmt.Sprintf("%s sent switching orders to %d or more stations within a minute. An operator switches one station at a time. Intruders who reach the control centre do this, and so does planned load reduction. Call the control room now. MITRE ATT&CK T1692.001.", sender, count),
		"ot_mass_switching")
}

var (
	// Words for wiping the memory that holds a device's program.
	erasesFirmware = regexp.MustCompile(`(?i)\b(flash|firmware|image|nand|boot ?loader|mtd\d?|system partition) (erased?|wiped?|wiping|erasing)\b|\b(erase|erasing|wipe|wiping) (the )?(flash|firmware|image|nand|chip|boot ?loader|boot|all|mtd\d?)\b|\bmtd erase\b|\bflash erase(all)?\b|\bformat flash\b`)
	standardName   = regexp.MustCompile(`(?i)^(default|admin\w*|root|user|guest|support|service)$`)
	goneQuiet      = regexp.MustCompile(`(?i)\b(heartbeat (lost|missed|timeout)|lost heartbeat|offline|unreachable|not responding|no response|stopped responding|connection lost|went dark)\b`)
	noVersion      = regexp.MustCompile(`(?i)^\s*(unknown|none|null|n/?a|-|0(\.0)*)?\s*$`)
)

func plainWords(text string) string { return strings.ReplaceAll(text, "_", " ") }

// erasedBy names the order with which a report says firmware is wiped, or "".
func erasedBy(event *core.SecurityEvent) string {
	for _, key := range []string{"command", "action", "operation", "command_line"} {
		text, _ := core.ScanText(getStringDetail(event, key), core.ShortText)
		if text == "" {
			continue
		}
		plain := plainWords(text)
		// Short status labels can use the shared literal filter without building a word cache.
		if len(plain) <= 256 {
			label := core.NewRuleText(plain)
			if label.Match(erasesFirmware) || key == "command" && label.Match(emptyFlash) {
				return text
			}
			continue
		}
		if erasesFirmware.MatchString(plain) || key == "command" && emptyFlash.MatchString(plain) {
			return text
		}
	}
	return ""
}

// checkFirmwareErase reports wiped firmware: one device, and then the wave. It
// is true when the report was such an order.
func (s *Shield) checkFirmwareErase(event *core.SecurityEvent) bool {
	order := erasedBy(event)
	if order == "" {
		return false
	}
	device := cmp.Or(getStringDetail(event, "device_id"), event.DestIP)
	if device != "" {
		s.plant.mu.Lock()
		s.plant.erased.Add(device, time.Now())
		s.plant.mu.Unlock()
	}
	version := getStringDetail(event, "firmware_version")
	engineer := s.knownEngineer(event)
	planned := engineer && !noVersion.MatchString(version)
	account := ""
	if user := cmp.Or(getStringDetail(event, "username"), getStringDetail(event, "user")); standardName.MatchString(user) {
		account = fmt.Sprintf(" It signed in with the standard account %q.", user)
	}
	severity := core.SeverityHigh
	switch {
	case engineer:
		severity = core.SeverityLow
	case emptyFlash.MatchString(getStringDetail(event, "command")):
		severity = core.SeverityCritical
	}
	if s.plant.once("erase " + device) {
		s.raiseAlert(event, severity,
			"Device Firmware Erased",
			fmt.Sprintf("Device %s got %q from %s.%s It cannot start again without new firmware. MITRE ATT&CK T1495, T1693.001.", device, truncate(order, 120), event.SourceIP, account),
			"firmware_erased")
	}
	sender := cmp.Or(event.SourceIP, getStringDetail(event, "operator"))
	if sender == "" || device == "" || planned {
		return true
	}
	if n := s.plant.reach("erase "+sender, device, eraseWindow, manyErased); n >= manyErased && s.plant.once("erase wave "+sender) {
		s.raiseAlert(event, core.SeverityCritical,
			"Firmware Erased On Many Devices",
			fmt.Sprintf("%s erased the firmware of %d or more devices within half an hour.%s Attackers do this to leave equipment dead. Stop this sender now. MITRE ATT&CK T1495, T1693.001.", sender, n, account),
			"firmware_mass_erase")
	}
	return true
}

// checkDeadAfterErase reports a device that stops answering after its firmware
// was erased.
func (s *Shield) checkDeadAfterErase(event *core.SecurityEvent, device string) {
	state := plainWords(getStringDetail(event, "action") + " " + getStringDetail(event, "status"))
	if !goneQuiet.MatchString(state) {
		return
	}
	s.plant.mu.Lock()
	at, ok := s.plant.erased.Get(device)
	s.plant.mu.Unlock()
	if !ok || time.Since(at) > 2*time.Hour || !s.plant.once("dead after erase") {
		return
	}
	s.raiseAlert(event, core.SeverityCritical,
		"Device Stopped Answering After Its Firmware Was Erased",
		fmt.Sprintf("Device %s no longer answers, %s after its firmware was erased. Check other devices that got the same order. MITRE ATT&CK T1495, T0826.", device, time.Since(at).Round(time.Second)),
		"firmware_dead_device")
}

// newcomerMemory is how long a device that joined the plant without a checked
// identity is still treated as new.
const newcomerMemory = 7 * 24 * time.Hour

// noteNewcomer remembers a device that appears in the control network and whose
// identity the network could not check.
func (s *Shield) noteNewcomer(event *core.SecurityEvent) {
	verified, reported := event.Details["identity_verified"]
	if !reported || !strings.EqualFold(fmt.Sprint(verified), "false") || event.SourceIP == "" {
		return
	}
	for _, key := range []string{"dst_zone", "src_zone", "zone", "network_zone", "segment"} {
		if inZones(strings.ToLower(getStringDetail(event, key)), plantZones) {
			s.plant.mu.Lock()
			if _, known := s.plant.newcomers.Get(event.SourceIP); !known {
				s.plant.newcomers.Add(event.SourceIP, time.Now())
			}
			s.plant.mu.Unlock()
			return
		}
	}
}

// newcomer is true for such a device unless the operator's inventory lists it.
func (s *Shield) newcomer(address string) bool {
	if s.declared != nil && s.declared.byIP[normalizeIP(address)] != nil {
		return false
	}
	s.plant.mu.Lock()
	defer s.plant.mu.Unlock()
	at, ok := s.plant.newcomers.Get(address)
	return ok && time.Since(at) < newcomerMemory
}

// engineerZone remembers from which zone a checked operator works, for the
// orders whose record names no zone. It returns the zone to judge this one by.
func (s *Shield) engineerZone(event *core.SecurityEvent) string {
	zone := strings.ToLower(strings.TrimSpace(getStringDetail(event, "src_zone")))
	operator := getStringDetail(event, "operator")
	if !yes(event, "identity_verified") || operator == "" || event.SourceIP == "" {
		return zone
	}
	key := event.SourceIP + " " + strings.ToLower(operator)
	s.plant.mu.Lock()
	defer s.plant.mu.Unlock()
	if zone != "" {
		s.plant.zones.Add(key, zoneSeen{zone, time.Now()})
		return zone
	}
	if seen, ok := s.plant.zones.Get(key); ok && time.Since(seen.at) < 12*time.Hour {
		return seen.zone
	}
	return ""
}

type zoneSeen struct {
	zone string
	at   time.Time
}
