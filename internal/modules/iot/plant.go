package iot

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	manySwitches = 10 // different breakers or valves moved by one sender in ten minutes
	knownValues  = 20 // values seen before a new one can be called strange
)

var (
	officeZones  = map[string]bool{"corporate": true, "office": true, "it": true, "guest": true, "internet": true, "external": true, "iot": true, "user": true, "users": true, "wifi": true, "wireless": true, "vpn": true, "remote": true, "vendor": true, "supplier": true, "dmz": true}
	plantZones   = map[string]bool{"control": true, "ot": true, "ics": true, "scada": true, "plc": true, "process": true, "field": true, "safety": true, "cell": true, "substation": true}
	remoteHelp   = regexp.MustCompile(`(?i)\b(teamviewer|anydesk|rustdesk|screenconnect|connectwise|logmein|splashtop|ultraviewer|supremo|atera|remoteutilities|vnc\w*|ammyy\w*|quickassist)\b`)
	switchGear   = regexp.MustCompile(`(?i)\b(breaker|feeder|recloser|disconnector|switchgear|busbar|circuit|valve)`)
	powerSwitch  = regexp.MustCompile(`(?i)\b(breaker|feeder|recloser|disconnector|switchgear|busbar|circuit)`)
	switchedOff  = regexp.MustCompile(`(?i)^\s*(off|open|trip|0|false|close|closed|shut)\s*$`)
	deviceTakers = regexp.MustCompile(`(?i)\bsshd?_?(auth_?keys|enable\s*=\s*1)|authorized_keys|\b(telnetd|dropbear)\s+-\w*[lp]|\b(wget|curl|tftp|busybox)\b[^;|&]*(;|\||&&)\s*(chmod\b[^;&|]*[;&]+\s*)?(\./|/tmp/|(ba|a)?sh\b)|\blog_level\s*=\s*0\b|\brm\s+-\w*f\w*\s+\S*(syslog|/var/log|messages)`)
	noSignIn     = regexp.MustCompile(`(?i)\b(without|no|bypass\w*)\s+(a\s+)?(login|log-in|sign-?in|auth\w*|password|credentials?)\b|\bunauthenticated\b`)

	safetyOff    = regexp.MustCompile(`(?i)\b(interlock|safety|sis|esd|emergency\W?stop)\w*\W*(\w+\W+)?(bypass|disabl|inhibit|overrid|defeat|suppress|off\b)|\b(bypass|disabl|inhibit|overrid|defeat|suppress)\w*\W+(\w+\W+)?(interlock|safety|sis\b|esd\b)`)
	alarmOff     = regexp.MustCompile(`(?i)\balarm\w*\W*(\w+\W+)?(disabl|inhibit|suppress|off\b|shelv|mute|silenc)|\b(disabl|inhibit|suppress|shelv|mute|silenc)\w*\W+(\w+\W+)?alarm`)
	emptyFlash   = regexp.MustCompile(`(?i)\b(image\s+)?size\s*[=:]?\s*0(\s*(b|bytes?))?\s*$|\b0\s+bytes\b|\bflash\W*erase|\berase\W*(all|flash|chip)`)
	simpleDevice = regexp.MustCompile(`(?i)\b(camera|cam|doorbell|thermostat|sensor|tv|television|display|light\w*|bulb|badge\W?reader|intercom|speaker|hvac|kettle|fridge)\b`)
	adminName    = regexp.MustCompile(`(?i)(^|[\\/._-])(\w*admin\w*|adm|root|\w*adm|backup\w*|svc\W?backup|domain\W?admin\w*)$`)
	leadNumber   = regexp.MustCompile(`^\s*[-+]?\d+(\.\d+)?([eE][-+]?\d+\b)?`)
)

// inZones reports a zone name with one of the words, such as vendor_vpn.
func inZones(zone string, words map[string]bool) bool {
	return words[zone] || slices.ContainsFunc(strings.FieldsFunc(zone, func(r rune) bool { return strings.ContainsRune("_- ./:", r) }), func(word string) bool { return words[word] })
}

// checkSimpleDevice reports a camera or similar that signs in to a file server or
// desktop as an administrator. Such devices often have no protection of their own.
func (s *Shield) checkSimpleDevice(event *core.SecurityEvent) {
	kind, user := strings.ReplaceAll(getStringDetail(event, "device_type"), "_", " "), getStringDetail(event, "username")
	if !simpleDevice.MatchString(kind) || !adminName.MatchString(user) {
		return
	}
	switch protocol, port := strings.ToLower(getStringDetail(event, "protocol")), getIntDetail(event, "dest_port"); {
	case protocol == "smb", protocol == "rdp", protocol == "ssh", protocol == "winrm", port == 445, port == 3389, port == 22, port == 5985, port == 5986:
	default:
		return
	}
	if device := getStringDetail(event, "device_id"); s.plant.once("simple " + device + " " + event.DestIP) {
		s.raiseAlert(event, core.SeverityHigh,
			"Device Signs In As An Administrator",
			fmt.Sprintf("%s (%s) opened a connection to %s as %q. Attackers encrypt files from devices that run no protection. Cut it off and change the password. MITRE ATT&CK T1021.002, T1078.", device, kind, event.DestIP, user),
			"device_admin_login")
	}
}

func onInternet(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Unmap().IsGlobalUnicast() && !a.Unmap().IsPrivate()
}

// outsider reports an address of the internet. A plant can have public addresses:
// the zones setting decides then. A zone that only the event names does not count,
// because anybody who can send an event could write it.
func (s *Shield) outsider(address string) bool {
	zone := s.zones.of(address)
	return zone == internet || zone == "" && onInternet(address)
}

// sameNetwork reports two private addresses that one router could hand out.
func sameNetwork(a, b string) bool {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX != nil || errY != nil || !x.Unmap().IsPrivate() {
		return false
	}
	bits := 24
	if x = x.Unmap(); x.Is6() {
		bits = 64
	}
	network, err := x.Prefix(bits)
	return err == nil && network.Contains(y.Unmap())
}

// plantWatch remembers which switches a sender moved and which values are usual.
type plantWatch struct {
	mu       sync.Mutex
	moved    *lru.Cache[string, *movedSwitches]
	values   *lru.Cache[string, *valueRange]
	reported *lru.Cache[string, time.Time]
	outside  *lru.Cache[string, limitTold]
	habits   *lru.Cache[string, *habit]
	asked    *lru.Cache[string, map[string]time.Time]

	reached   *lru.Cache[string, map[string]time.Time] // places one sender reached
	erased    *lru.Cache[string, time.Time]            // devices whose firmware was wiped
	newcomers *lru.Cache[string, time.Time]            // unchecked devices in the plant
	zones     *lru.Cache[string, zoneSeen]             // where checked operators work

	sums     *lru.Cache[string, *sum]
	openSums int
	sumAfter time.Duration
}

// A scan of the plant can take hours, one controller at a time.
const (
	sweepWindow  = 24 * time.Hour
	sweepDevices = 10
)

type habit struct {
	last time.Time
	days int // how often it was reported on a new day
}

type movedSwitches struct {
	since   time.Time
	targets map[string]bool
}

type valueRange struct {
	n        int
	low, top float64
	first    []float64 // until there are knownValues of them

	odd     float64 // a value outside the range that came back
	oddDay  time.Time
	oddDays int
}

func newPlantWatch() *plantWatch {
	moved, _ := lru.New[string, *movedSwitches](4096)
	values, _ := lru.New[string, *valueRange](50000)
	reported, _ := lru.New[string, time.Time](4096)
	outside, _ := lru.New[string, limitTold](4096)
	habits, _ := lru.New[string, *habit](32768)
	asked, _ := lru.New[string, map[string]time.Time](4096)
	reached, _ := lru.New[string, map[string]time.Time](4096)
	erased, _ := lru.New[string, time.Time](8192)
	newcomers, _ := lru.New[string, time.Time](4096)
	zones, _ := lru.New[string, zoneSeen](1024)
	sums, _ := lru.New[string, *sum](mostSums)
	return &plantWatch{sums: sums, sumAfter: sumAfter, moved: moved, values: values, reported: reported, outside: outside, habits: habits, asked: asked,
		reached: reached, erased: erased, newcomers: newcomers, zones: zones}
}

// identified counts the devices a sender asked who they are within a day. It
// is true at the tenth and at every later one, and the map never grows past that.
func (w *plantWatch) identified(sender, device string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	seen, ok := w.asked.Get(sender)
	if !ok {
		seen = map[string]time.Time{}
		w.asked.Add(sender, seen)
	}
	for name, at := range seen {
		if time.Since(at) >= sweepWindow {
			delete(seen, name)
		}
	}
	if _, again := seen[device]; again || len(seen) < sweepDevices {
		seen[device] = time.Now()
	}
	return len(seen) == sweepDevices
}

// Words with which industrial protocols ask a device for its make and model.
var asksIdentity = regexp.MustCompile(`(?i)\b(read (device |module |cpu )?(identification|identity|id|szl)|(list|read|get|request) identity|(get|read) (device|module|cpu|plc|controller) (info|information|identification)|report (slave|server) id|who is|identify|get endpoints|find servers|szl read|device identification)\b`)

func readsIdentity(event *core.SecurityEvent, protocol string) bool {
	switch getIntDetail(event, "function_code") {
	case 17, 43: // Modbus report server id and read device identification
		if protocol == "modbus" || protocol == "modbus/tcp" {
			return true
		}
	}
	command, _ := core.ScanText(getStringDetail(event, "command")+" "+getStringDetail(event, "function_name"), core.ShortText)
	return asksIdentity.MatchString(strings.NewReplacer("_", " ", "-", " ").Replace(command))
}

// checkIdentitySweep reports one sender that asks many controllers who they are,
// however slowly. Attackers list the plant before they choose what to break.
func (s *Shield) checkIdentitySweep(event *core.SecurityEvent) {
	protocol := strings.ToLower(getStringDetail(event, "protocol"))
	device := event.DestIP + " " + getStringDetail(event, "device_id")
	if event.SourceIP == "" || device == " " || !readsIdentity(event, protocol) || !s.plant.identified(event.SourceIP, device) {
		return
	}
	from := strings.ToLower(strings.TrimSpace(getStringDetail(event, "src_zone")))
	newcomer := s.newcomer(event.SourceIP)
	days, report := s.plant.again("sweep "+event.SourceIP, sweepWindow)
	if !report {
		return
	}
	// Inventory tools do this from inside the plant, every day.
	severity, where := core.SeverityMedium, "a zone the record does not name"
	switch {
	case newcomer:
		severity, where = core.SeverityHigh, "a device that joined the plant network without a checked identity"
	case s.outsider(event.SourceIP) || inZones(from, officeZones) && !inZones(from, plantZones):
		severity, where = core.SeverityHigh, "outside the plant network"
	case inZones(from, plantZones) || inZones(from, engineeringZones) || days > 3 ||
		// A monitoring network, and a sender named as the tool that takes stock.
		inZones(from, watchingZones) && inventoryName.MatchString(getStringDetail(event, "operator")+" "+getStringDetail(event, "process_name")+" "+getStringDetail(event, "username")):
		severity, where = core.SeverityLow, "the plant network or a sender that does this often"
	}
	observed := *event
	observed.ObservationOnly = true // it may be the inventory tool
	s.raiseAlert(&observed, severity,
		"Many Controllers Asked Who They Are",
		fmt.Sprintf("%s asked %d or more controllers for their make and model within a day, from %s. Attackers list a plant this way before they act, and inventory tools do the same. Find out who runs that machine. MITRE ATT&CK T0846, T0888.", event.SourceIP, sweepDevices, where),
		"ot_identity_sweep")
}

var (
	engineeringZones = map[string]bool{"engineering": true}
	watchingZones    = map[string]bool{"monitoring": true, "management": true, "mgmt": true}
	inventoryName    = regexp.MustCompile(`(?i)(asset|inventory|discovery)`)
	plantLanguages   = map[string]bool{"s7": true, "s7comm": true, "s7comm-plus": true, "s7commplus": true, "enip": true, "ethernet/ip": true, "ethernetip": true, "cip": true, "codesys": true, "fins": true, "melsec": true, "slmp": true, "ads": true, "pccc": true, "umas": true}
	bareStop         = regexp.MustCompile(`(?i)^\s*(stop|halt)\s*$`)
	aController      = regexp.MustCompile(`(?i)(^| )(plc|cpu|controller|rtu)\d*( |$)`)
)

// stopsController is true for an order that says only "stop" and is aimed at a
// controller itself. A stop for one pump or belt is ordinary work.
func stopsController(event *core.SecurityEvent, protocol, command, target string) bool {
	if !bareStop.MatchString(command) {
		return false
	}
	words := strings.NewReplacer("_", " ", "-", " ", ".", " ", "/", " ")
	device := getStringDetail(event, "device_id")
	if target != "" && !strings.EqualFold(target, device) && !aController.MatchString(words.Replace(target)) {
		return false
	}
	return plantLanguages[protocol] || aController.MatchString(words.Replace(device+" "+getStringDetail(event, "device_type")+" "+target))
}

// once is true the first time in ten minutes, so a long attack stays readable.
func (w *plantWatch) once(key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if at, ok := w.reported.Get(key); ok && time.Since(at) < 10*time.Minute {
		return false
	}
	w.reported.Add(key, time.Now())
	return true
}

type limitTold struct {
	at   time.Time
	away float64
}

// outOfLimit is once for values outside a limit. A small step over the limit
// must not hide a large one right after it, so more than twice as far is told again.
func (w *plantWatch) outOfLimit(key string, away float64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if told, ok := w.outside.Get(key); ok && time.Since(told.at) < 10*time.Minute && !(away > 2*told.away) {
		return false
	}
	w.outside.Add(key, limitTold{time.Now(), away})
	return true
}

// again counts on how many days something happened, and says if it is time to
// report it once more.
func (w *plantWatch) again(key string, wait time.Duration) (days int, report bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	h, ok := w.habits.Get(key)
	if !ok {
		h = &habit{}
		w.habits.Add(key, h)
	}
	since := time.Since(h.last)
	if since < wait {
		return h.days, false
	}
	if since >= 20*time.Hour {
		h.days++
	}
	h.last = time.Now()
	return h.days, true
}

// knows is true when enough values were seen to judge by them.
func (w *plantWatch) knows(target string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.values.Get(target)
	return ok && r.n >= knownValues
}

// switched is true when this sender has just moved many different switches.
func (w *plantWatch) switched(sender, target string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	m, ok := w.moved.Get(sender)
	if !ok || time.Since(m.since) > 10*time.Minute {
		m = &movedSwitches{since: time.Now(), targets: map[string]bool{}}
		w.moved.Add(sender, m)
	}
	if m.targets[target] || len(m.targets) >= manySwitches {
		return false
	}
	m.targets[target] = true
	return len(m.targets) == manySwitches
}

// strange reports a value far outside everything written there before. It learns
// such a value only when it comes back on three later days, as a new product does.
func (w *plantWatch) strange(target string, value float64) (valueRange, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.values.Get(target)
	if !ok {
		r = &valueRange{}
		w.values.Add(target, r)
	}
	if r.n < knownValues {
		r.first = append(r.first, value)
		if r.n++; r.n == knownValues {
			// One absurd value on each side must not become the usual range.
			slices.Sort(r.first)
			r.low, r.top, r.first = r.first[1], r.first[knownValues-2], nil
		}
		return *r, false
	}
	// Half the usual width on each side, and never less than the largest value itself.
	room := max((r.top-r.low)/2, r.top, -r.low)
	if room > 0 && (value > r.top+room || value < r.low-room) {
		usual := *r
		if r.oddDays == 0 || math.Abs(value-r.odd) > math.Abs(r.odd)/10 {
			r.odd, r.oddDay, r.oddDays = value, time.Now(), 1
		} else if time.Since(r.oddDay) >= 20*time.Hour {
			r.oddDay = time.Now()
			if r.oddDays++; r.oddDays > 3 {
				r.low, r.top, r.oddDays = min(r.low, value), max(r.top, value), 0
			}
		}
		return usual, true
	}
	r.n++
	r.low, r.top = min(r.low, value), max(r.top, value)
	return *r, false
}

// fromOutside reports a change of the process that came from an office network,
// the internet or a program for remote support.
func (s *Shield) fromOutside(event *core.SecurityEvent, changes bool, command, target string) (outside, told bool) {
	from := strings.ToLower(strings.TrimSpace(getStringDetail(event, "src_zone")))
	to := strings.ToLower(strings.TrimSpace(getStringDetail(event, "dst_zone")))
	program := getStringDetail(event, "process_name")
	device := cmp.Or(getStringDetail(event, "device_id"), event.DestIP)
	outside = inZones(from, officeZones) && !inZones(from, plantZones) && (inZones(to, plantZones) || to == "") || s.outsider(event.SourceIP)
	if outside && anyFlow(s.allowedFlows, flowEnd{normalizeIP(event.SourceIP), from}, flowEnd{normalizeIP(event.DestIP), to}, getIntDetail(event, "dest_port")) {
		outside = false // the owner wants it
	}
	if !changes || !outside && !remoteHelp.MatchString(program) {
		return outside, false
	}
	if s.plant.once("outside " + event.SourceIP + " " + device) {
		severity, place := core.SeverityHigh, from
		if from == internet || s.outsider(event.SourceIP) {
			severity, place = core.SeverityCritical, "the internet"
		}
		if place == "" {
			place = "a remote support program"
		}
		s.raiseEach(event, severity,
			"Plant Control From Outside",
			fmt.Sprintf("%q for %s on %s came from %s (%s %s). Only the control network should change the process. MITRE ATT&CK T1692.001.", command, target, device, place, event.SourceIP, program),
			"ot_command_outside", event.SourceIP+" "+program, device, "controllers")
	}
	return outside, true
}

// checkPlantCommand judges who sends an order to the plant and how it compares
// with earlier orders.
func (s *Shield) checkPlantCommand(event *core.SecurityEvent, command, target, value string, ownLimit bool) {
	device := cmp.Or(getStringDetail(event, "device_id"), event.DestIP)
	changes := changesProcess.MatchString(command)
	outside, _ := s.fromOutside(event, changes, command, target)

	if part := command + " " + target; safetyOff.MatchString(part) && s.plant.once("safety "+device+" "+target) {
		s.raiseAlert(event, core.SeverityHigh,
			"Safety Function Switched Off",
			fmt.Sprintf("%q for %s on %s came from %s. Nothing stops the process now if it runs out of its limits. Planned maintenance does this too, so call the control room. MITRE ATT&CK T0838, T0880.", command, target, device, event.SourceIP),
			"ot_safety_off")
	} else if alarmOff.MatchString(part) && s.plant.once("alarm "+device+" "+target) {
		severity := core.SeverityLow // operators silence nuisance alarms daily
		if outside {
			severity = core.SeverityHigh
		}
		s.raiseAlert(event, severity,
			"Plant Alarm Silenced",
			fmt.Sprintf("%q for %s on %s came from %s. Operators no longer see this problem. MITRE ATT&CK T0838.", command, target, device, event.SourceIP),
			"ot_alarm_off")
	}

	if (changes || switchGear.MatchString(command)) && switchGear.MatchString(command+" "+target) && (switchedOff.MatchString(value) || switchedOff.MatchString(getStringDetail(event, "action"))) &&
		s.plant.switched(fmt.Sprint(event.SourceIP, " ", device, powerSwitch.MatchString(command+" "+target)), target) {
		// A batch closes its valves every day. Breakers are never moved like that.
		severity := core.SeverityHigh
		if days, _ := s.plant.again("burst "+event.SourceIP+" "+device, 0); days > 1 && !powerSwitch.MatchString(command+" "+target) {
			severity = core.SeverityLow
		}
		observed := *event
		observed.ObservationOnly = true // it is often the control room itself
		s.raiseAlert(&observed, severity,
			"Many Breakers Or Valves Moved At Once",
			fmt.Sprintf("%s switched %d different parts of %s within ten minutes. Attacks on power grids look like this, and planned load reduction does too. Call the control room. MITRE ATT&CK T1692.001.", event.SourceIP, manySwitches, device),
			"ot_command_burst")
	}

	if ownLimit {
		return // the owner said what is right
	}
	number, err := strconv.ParseFloat(cmp.Or(strings.TrimSpace(leadNumber.FindString(value)), strings.TrimSpace(value)), 64)
	if err != nil || !changes || target == "" {
		return
	}
	if math.IsNaN(number) || math.IsInf(number, 0) {
		if s.plant.once("no number " + event.SourceIP + " " + device + " " + target) {
			s.raiseAlert(event, core.SeverityHigh,
				"Setpoint Is Not A Number",
				fmt.Sprintf("%s on %s was set to %s. Such a value can stop or confuse a controller, and no control program sends it on purpose. MITRE ATT&CK T0836.", target, device, value),
				"ot_out_of_range")
		}
		return
	}
	if usual, strange := s.plant.strange(device+" "+target, number); strange && s.plant.once("strange "+device+" "+target) {
		observed := *event
		observed.ObservationOnly = true
		s.raiseAlert(&observed, core.SeverityHigh,
			"Setpoint Far From Every Earlier Value",
			fmt.Sprintf("%s on %s was set to %s. The %d usual values before it were between %g and %g. If this is a new product, it is learned after a few days. MITRE ATT&CK T0836.", target, device, value, usual.n, usual.low, usual.top),
			"ot_out_of_range")
	}
}

// checkDeviceCommand judges a command that ran on a router, camera or similar.
func (s *Shield) checkDeviceCommand(event *core.SecurityEvent, device string) {
	command, action := getStringDetail(event, "command"), getStringDetail(event, "action")
	open := noSignIn.MatchString(action)
	if !open && !deviceTakers.MatchString(command) || !s.plant.once("device "+device) {
		return
	}
	severity, why := core.SeverityHigh, "It gives someone lasting access, runs a file from elsewhere or hides traces."
	if open {
		severity, why = core.SeverityCritical, "It was done without signing in, so the device has a hole that others can use too."
	}
	s.raiseAlert(event, severity,
		"Device Taken Over",
		fmt.Sprintf("%s got a command from %s: %q. %s Reset the device to a clean firmware and close its management page to the internet. MITRE ATT&CK T1190, T1098.004.", device, event.SourceIP, truncate(command+" "+action, 200), why),
		"device_backdoor")
}
