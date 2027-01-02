package iot

// The list of devices that the events show: what is on the network, since when,
// and who talks to the controllers. It is kept over a restart. The list is what
// 1-SEC saw. The file in device_inventory is what the owner says; export turns
// the first into a draft of the second.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxSeenDevices    = 20_000
	maxDeviceIPs      = 16
	maxDeviceWords    = 32  // protocols and sources of one device
	maxTalks          = 256 // learned contacts of one device
	maxAllTalks       = 200_000
	maxDeviceListFile = 256 << 20
	roomAtOnce        = 1000 // devices that leave a full list together
	defaultKeepDays   = 90
	twiceWindow       = 10 * time.Minute
	twiceController   = 24 * time.Hour // a controller keeps its address for years
)

// SeenDevice is one entry of the list.
type SeenDevice struct {
	Name     string   `json:"name,omitempty"`
	MAC      string   `json:"mac,omitempty"`
	IPs      []string `json:"ips,omitempty"` // the newest first
	Vendor   string   `json:"vendor,omitempty"`
	Model    string   `json:"model,omitempty"`
	Type     string   `json:"type,omitempty"`
	Firmware string   `json:"firmware_version,omitempty"`
	// PrivateMAC marks an address that the device made up itself, as phones do.
	PrivateMAC bool      `json:"private_mac,omitempty"`
	Protocols  []string  `json:"protocols,omitempty"`
	Sources    []string  `json:"sources,omitempty"`
	First      time.Time `json:"first_seen"`
	Last       time.Time `json:"last_seen"`
	UsedTwice  time.Time `json:"address_used_twice,omitzero"`

	// LearnSince is set for a controller while and after its contacts are learned.
	LearnSince time.Time `json:"learn_since,omitzero"`
	Talks      []*Talk   `json:"contacts,omitempty"`
	// Judged are the addresses whose contacts are in Talks. They stay with the
	// address when another device takes it.
	Judged []string `json:"judged,omitempty"`
	// Advised are the advisories that an alert named for this device.
	Advised []string `json:"advised,omitempty"`

	lost      map[string]time.Time // addresses that another device took over
	heard     map[string]time.Time // logs in which an important device spoke since the last look
	important bool
}

type deviceWatch struct {
	mu    sync.Mutex
	now   func() time.Time
	file  string // empty: kept in memory only
	most  int    // bytes in that file
	keep  time.Duration
	learn time.Duration // 0: contacts are not learned
	since time.Time     // when this list was begun

	devices []*SeenDevice
	byMAC   map[string]*SeenDevice
	byIP    map[string]*SeenDevice
	byName  map[string]*SeenDevice
	talks   int

	changed, moved bool // something new to save; only times to save
	saved          time.Time
	problem        string
	full, talkFull int64
	overflow       atomic.Bool                      // the list was full and nobody was told yet
	stillFull      time.Time                        // nothing could leave it; do not look again before
	inPlant        func(ip string) bool             // from the zones setting
	important      map[string]*voice                // by the word in the settings
	marked         []*SeenDevice                    // the devices that they name now
	sources        map[string]time.Time             // when the logs of those last said anything
	toldBefore     *lru.Cache[contactKey, toldOnce] // contacts that left a full list
}

// DeviceListStatus is the summary for the module evidence.
type DeviceListStatus struct {
	Configured    bool
	Devices       int
	NewToday      int
	Learning      int // controllers whose contacts are still learned
	NewContacts   int // contacts that nobody accepted yet
	NotKept       int64
	ContactsLost  int64
	KeptInMemory  bool // there is no data folder to save it in
	Since         time.Time
	LastSaved     time.Time
	Problem       string
	LearnDays     int
	KeepDays      int
	ZonesByNumber int // networks in the zones setting

	// Devices in important_devices, and those of them that are not judged now.
	Important         int
	ImportantSilent   int
	ImportantLearning int // less than two weeks, or not on enough days
	ImportantNotHeard int // never spoke in any log
	ImportantNoLogs   int // the logs that usually show them are quiet
}

func dayCount(settings map[string]any, key string, standard, most int) (int, error) {
	raw, set := settings[key]
	if !set {
		return standard, nil
	}
	n, ok := wholeNumber(raw)
	if !ok || n < 1 || n > most {
		return 0, fmt.Errorf("%s must be a whole number from 1 to %d", key, most)
	}
	return n, nil
}

func loadDeviceWatch(settings map[string]any) (*deviceWatch, error) {
	on := false
	if raw, set := settings["device_list"]; set {
		var ok bool
		if on, ok = raw.(bool); !ok {
			return nil, errors.New("device_list must be true or false")
		}
	}
	keep, err := dayCount(settings, "device_list_keep_days", defaultKeepDays, 3650)
	if err != nil {
		return nil, err
	}
	learn, err := dayCount(settings, "learn_contacts_days", 0, 365)
	if err != nil {
		return nil, err
	}
	important, err := loadImportant(settings)
	if err != nil {
		return nil, err
	}
	if !on {
		for _, key := range []string{"device_list_keep_days", "important_devices", "learn_contacts_days"} {
			if settings[key] != nil {
				return nil, fmt.Errorf("%s needs device_list: true", key)
			}
		}
		return nil, nil
	}
	w := newDeviceWatch(time.Duration(keep)*24*time.Hour, time.Duration(learn)*24*time.Hour)
	w.important = important
	return w, nil
}

func newDeviceWatch(keep, learn time.Duration) *deviceWatch {
	told, _ := lru.New[contactKey, toldOnce](8192)
	return &deviceWatch{toldBefore: told, most: maxDeviceListFile, now: time.Now, since: time.Now(), keep: keep, learn: learn, byMAC: map[string]*SeenDevice{}, byIP: map[string]*SeenDevice{}, byName: map[string]*SeenDevice{}}
}

type deviceFile struct {
	Version int           `json:"version"`
	Since   time.Time     `json:"since"`
	Devices []*SeenDevice `json:"devices"`

	Important map[string]*voice `json:"important,omitempty"`
}

// open reads the saved list. A file that cannot be read is put aside, so that a
// person can look at it, and the list starts new.
func (w *deviceWatch) open(dataDir string) {
	if info, err := os.Stat(dataDir); dataDir == "" || err != nil || !info.IsDir() {
		return // as in a test: kept in memory
	}
	dir := filepath.Join(dataDir, "iot")
	if err := errors.Join(os.MkdirAll(dir, 0o700), core.RestrictPrivatePath(dir, true)); err != nil {
		w.problem = "the folder for the device list cannot be used: " + err.Error()
		return
	}
	file := filepath.Join(dir, "devices.json")
	data, err := readBounded(file, maxDeviceListFile)
	if errors.Is(err, fs.ErrNotExist) {
		w.file = file
		return
	}
	var saved deviceFile
	if err == nil {
		if err = json.Unmarshal(data, &saved); err == nil && (saved.Version != 1 || len(saved.Devices) > 2*maxSeenDevices) {
			err = errors.New("it is from another version of 1-SEC, or too long")
		}
	}
	if err != nil {
		w.problem = "the saved device list could not be read and a new one was started: " + err.Error()
		if os.Rename(file, file+".unreadable") == nil {
			w.file = file
		}
		return
	}
	w.file = file
	if !saved.Since.IsZero() && saved.Since.Before(w.now()) {
		w.since = saved.Since
	}
	for word := range w.important { // what the settings no longer name is forgotten
		if v := saved.Important[word]; v != nil {
			w.important[word] = v
		}
	}
	for _, d := range saved.Devices {
		if d == nil {
			continue
		}
		d.Talks = slices.DeleteFunc(d.Talks, func(t *Talk) bool { return t == nil })
		d.notInFuture(w.now())
		if d.Talks = d.Talks[:min(len(d.Talks), maxTalks)]; w.talks+len(d.Talks) > maxAllTalks {
			d.Talks = nil
		}
		w.talks += len(d.Talks)
		d.IPs = d.IPs[:min(len(d.IPs), maxDeviceIPs)]
		d.Judged = slices.DeleteFunc(d.Judged, func(ip string) bool { return !slices.Contains(d.IPs, ip) })
		w.devices = append(w.devices, d)
		w.index(d)
	}
}

// notInFuture repairs a list that was written while the clock of this computer was
// years ahead. Learning would not end, and nothing would be told again.
func (d *SeenDevice) notInFuture(now time.Time) {
	times := []*time.Time{&d.First, &d.Last, &d.UsedTwice, &d.LearnSince}
	for _, t := range d.Talks {
		times = append(times, &t.First, &t.Last, &t.Told)
	}
	for _, at := range times {
		if at.After(now) {
			*at = now
		}
	}
}

func (w *deviceWatch) index(d *SeenDevice) {
	if d.MAC != "" {
		w.byMAC[d.MAC] = d
	}
	for _, ip := range d.IPs {
		if w.byIP[ip] == nil {
			w.byIP[ip] = d
		}
	}
	if d.Name != "" {
		w.byName[strings.ToLower(d.Name)] = d
	}
}

func (w *deviceWatch) drop(gone func(*SeenDevice) bool) {
	w.devices = slices.DeleteFunc(w.devices, func(d *SeenDevice) bool {
		if !gone(d) {
			return false
		}
		if w.byMAC[d.MAC] == d {
			delete(w.byMAC, d.MAC)
		}
		for _, ip := range d.IPs {
			if w.byIP[ip] == d {
				delete(w.byIP, ip)
			}
		}
		if name := strings.ToLower(d.Name); w.byName[name] == d {
			delete(w.byName, name)
		}
		w.talks -= len(d.Talks)
		w.changed = true
		return true
	})
}

// save writes the list when it changed. Only newer times are written every ten
// minutes, because a busy network changes them all the time.
func (w *deviceWatch) save(force bool) error {
	w.mu.Lock()
	now := w.now()
	if w.file == "" || !w.changed && !(w.moved && (force || now.Sub(w.saved).Abs() >= 10*time.Minute)) {
		w.mu.Unlock()
		return nil
	}
	data, err := json.Marshal(deviceFile{1, w.since, w.devices, w.important})
	w.changed, w.moved = false, false
	w.mu.Unlock()
	if err == nil && len(data) > w.most {
		// Too long to be read again, and then all that was learned would be gone.
		err = fmt.Errorf("it would be longer than %d MB; the one of %s stays. Lower device_list_keep_days", w.most>>20, w.saved.Format(time.DateTime))
	}
	if err == nil {
		err = core.WritePrivateFile(w.file, data)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		w.changed, w.problem = true, "the device list could not be saved: "+err.Error()
		return err
	}
	w.saved = now
	if strings.HasPrefix(w.problem, "the device list could not be saved") {
		w.problem = ""
	}
	return nil
}

func (s *Shield) keepDeviceList(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		w := s.seen
		w.mu.Lock()
		now := w.now()
		w.drop(func(d *SeenDevice) bool { return now.Sub(d.Last) > w.keep })
		w.mu.Unlock()
		if len(w.important) > 0 {
			s.tellSilent()
		}
		err := w.save(false)
		if err != nil && !failed {
			s.logger.Warn().Err(err).Msg("the device list could not be saved; it stays in memory")
		}
		failed = err != nil
	}
}

// deviceFacts is what one event says about one device.
type deviceFacts struct {
	ip, mac, name, vendor, model, kind, firmware string
	protocol, source                             string
	hostname                                     string // what the device calls itself
	spoke                                        bool   // the device itself sent something
}

// addMissing keeps the words of a list short and once.
func addMissing(list []string, word string) ([]string, bool) {
	if word = core.PlainText(word, 64); word == "" || len(list) >= maxDeviceWords || slices.Contains(list, word) {
		return list, false
	}
	return append(list, word), true
}

func setText(field *string, value string) bool {
	if value = core.PlainText(value, 200); value == "" || *field == value {
		return false
	}
	*field = value
	return true
}

// note finds or adds the device. isNew is true for a device the list did not
// hold, and twice is true when two devices use its address at the same time.
func (w *deviceWatch) note(f deviceFacts) (d *SeenDevice, isNew, twice bool) {
	now := w.now()
	if strings.EqualFold(f.name, f.ip) || strings.EqualFold(f.name, f.mac) || normalizeMAC(f.name) != "" {
		f.name = ""
	}
	f.name = core.PlainText(f.name, 200)
	switch {
	case f.mac != "":
		if d = w.byMAC[f.mac]; d == nil {
			if at := w.byIP[f.ip]; at != nil && at.MAC == "" {
				d = at // known by its address until now
			} else if named := w.byName[strings.ToLower(f.name)]; f.name != "" && named != nil && named.MAC == "" {
				d = named
			}
		}
	case f.ip != "":
		d = w.byIP[f.ip]
		if named := w.byName[strings.ToLower(f.name)]; d == nil && f.name != "" && named != nil {
			d = named
		}
	case f.name != "":
		d = w.byName[strings.ToLower(f.name)]
	}
	if d == nil {
		if f.ip == "" && f.mac == "" && f.name == "" {
			return nil, false, false
		}
		if !w.makeRoom() {
			w.full++
			return nil, false, false
		}
		d, isNew = &SeenDevice{First: now}, true
		w.devices = append(w.devices, d)
		w.changed = true
	}
	d.Last, w.moved = now, true
	if f.spoke && d.important && (d.heard[f.source] != (time.Time{}) || len(d.heard) < maxDeviceWords) {
		if d.heard == nil {
			d.heard = map[string]time.Time{}
		}
		d.heard[f.source] = now
	}
	if f.mac != "" && d.MAC == "" {
		d.MAC, w.changed = f.mac, true
		d.PrivateMAC = len(f.mac) > 1 && strings.ContainsRune("26ae", rune(f.mac[1]))
		w.byMAC[f.mac] = d
	}
	if f.ip != "" && (len(d.IPs) == 0 || d.IPs[0] != f.ip || w.byIP[f.ip] != d) {
		twice = w.move(d, f.ip, now)
	}
	if f.name != "" && (d.Name == "" || !strings.EqualFold(d.Name, f.name)) {
		if w.byName[strings.ToLower(d.Name)] == d {
			delete(w.byName, strings.ToLower(d.Name))
		}
		d.Name, w.changed = f.name, true
		w.byName[strings.ToLower(f.name)] = d
	}
	// Any device can call itself plc-1. It never takes a name that is in use.
	if f.hostname != "" && d.Name == "" && w.byName[strings.ToLower(f.hostname)] == nil {
		d.Name, w.changed = f.hostname, true
		w.byName[strings.ToLower(f.hostname)] = d
	}
	for field, value := range map[*string]string{&d.Vendor: f.vendor, &d.Model: f.model, &d.Type: f.kind, &d.Firmware: f.firmware} {
		w.changed = setText(field, value) || w.changed
	}
	var added bool
	if d.Protocols, added = addMissing(d.Protocols, strings.ToLower(f.protocol)); added {
		w.changed = true
	}
	if d.Sources, added = addMissing(d.Sources, f.source); added {
		w.changed = true
	}
	return d, isNew, twice
}

// makeRoom is true when the list takes one more device. When it is full, devices
// leave it that matter least: those that made up their hardware address, as phones
// do and as a program does that wants to fill the list, then those that were seen
// for less than an hour. Controllers with learned contacts and devices of the plant
// stay, but for made-up ones that were hardly seen. The caller holds the lock.
func (w *deviceWatch) makeRoom() bool {
	if len(w.devices) < maxSeenDevices {
		return true
	}
	w.overflow.Store(true)
	now := w.now()
	if now.Before(w.stillFull) {
		return false
	}
	var ranks [4][]*SeenDevice
	for _, d := range w.devices {
		brief := d.Last.Sub(d.First) < time.Hour
		plant := w.inPlant != nil && slices.ContainsFunc(d.IPs, w.inPlant)
		switch {
		case !d.LearnSince.IsZero() || d.important:
		case d.PrivateMAC && !plant:
			ranks[0] = append(ranks[0], d)
		case brief && !plant:
			ranks[1] = append(ranks[1], d)
		case brief && d.PrivateMAC:
			ranks[2] = append(ranks[2], d)
		}
	}
	gone := map[*SeenDevice]bool{}
	for _, rank := range ranks {
		slices.SortFunc(rank, func(a, b *SeenDevice) int { return a.Last.Compare(b.Last) })
		for _, d := range rank[:min(len(rank), roomAtOnce-len(gone))] {
			gone[d] = true
		}
	}
	if len(gone) < roomAtOnce/10 { // not worth sorting the whole list for each event
		w.stillFull = now.Add(time.Minute)
	}
	w.full += int64(len(gone))
	w.drop(func(d *SeenDevice) bool { return gone[d] })
	return len(w.devices) < maxSeenDevices
}

// tellFull reports once a day that the list was full.
func (s *Shield) tellFull() {
	if !s.seen.overflow.Swap(false) {
		return
	}
	if _, report := s.plant.again("device list full", 24*time.Hour); !report {
		return
	}
	event := core.NewSecurityEvent(ModuleName, "device_list_problem", core.SeverityMedium, "the device list is full")
	event.ObservationOnly = true
	s.raiseAlert(event, core.SeverityMedium, "Device List Is Full",
		fmt.Sprintf("More than %d devices were seen. The oldest that made up their hardware address or were seen only for a short time leave the list; controllers and devices of the plant stay, and a new device in the plant is still reported. Either this is a busy guest network, or somebody invents devices to hide one. Look for a switch port or a wireless network with very many hardware addresses.", maxSeenDevices),
		"device_list_problem")
}

// takeContacts gives what was learned about an address to the device that takes
// it. Anybody can claim an address with one packet, so that must never make a
// contact less suspicious: the learning time does not start again, and what was
// normal only for the new owner is not normal here. The caller holds the lock.
func (w *deviceWatch) takeContacts(d, from *SeenDevice, ip string) {
	at := slices.Index(from.Judged, ip)
	if at < 0 {
		return
	}
	from.Judged = slices.Delete(from.Judged, at, at+1)
	if !slices.Contains(d.Judged, ip) {
		d.Judged = append(d.Judged, ip)
	}
	if from.LearnSince.IsZero() {
		return
	}
	if d.LearnSince.IsZero() || from.LearnSince.Before(d.LearnSince) {
		d.LearnSince = from.LearnSince
	}
	learning := w.learning(d)
	own := map[flowKey]*Talk{}
	for _, t := range d.Talks {
		own[flowKey{t.Partner, t.Port}] = t
	}
	talks := make([]*Talk, 0, len(from.Talks)+len(d.Talks))
	for _, t := range from.Talks {
		taken := *t
		taken.Codes = slices.Clone(t.Codes)
		if mine := own[flowKey{t.Partner, t.Port}]; mine != nil {
			taken.New, taken.FirstChange = t.New || mine.New, t.FirstChange || mine.FirstChange
			taken.Changes = t.Changes && mine.Changes || taken.FirstChange
			delete(own, flowKey{t.Partner, t.Port})
		}
		talks = append(talks, &taken)
	}
	for _, t := range d.Talks {
		if own[flowKey{t.Partner, t.Port}] == nil || len(talks) >= maxTalks {
			continue // one that does not fit is new when it comes again
		}
		t.New = t.New || !learning
		talks = append(talks, t)
	}
	w.talks += len(talks) - len(d.Talks)
	d.Talks = talks
	if len(from.Judged) == 0 || w.talks > maxAllTalks {
		w.talks -= len(from.Talks)
		from.Talks = nil // without them its partners are new, never known
	}
}

type flowKey struct {
	partner string
	port    int
}

// dropAddress makes room when a device has too many addresses. An address with
// contacts keeps them as an entry of its own.
func (w *deviceWatch) dropAddress(d *SeenDevice) {
	at := len(d.IPs) - 1
	for i := at; i > 0; i-- {
		if !slices.Contains(d.Judged, d.IPs[i]) {
			at = i
			break
		}
	}
	old := d.IPs[at]
	d.IPs = slices.Delete(d.IPs, at, at+1)
	if w.byIP[old] != d {
		return
	}
	delete(w.byIP, old)
	if slices.Contains(d.Judged, old) && len(w.devices) < 2*maxSeenDevices {
		alone := &SeenDevice{First: d.First, Last: d.Last, IPs: []string{old}}
		w.devices, w.byIP[old] = append(w.devices, alone), alone
		w.takeContacts(alone, d, old)
	}
}

// move gives the address to this device. When the address goes back and forth
// between two hardware addresses within minutes, both use it: a wrong setting, or
// somebody who pretends to be the other one. A new lease goes one way only.
func (w *deviceWatch) move(d *SeenDevice, ip string, now time.Time) (twice bool) {
	other := w.byIP[ip]
	if other != nil && other != d {
		other.IPs = slices.DeleteFunc(other.IPs, func(have string) bool { return have == ip })
		window := twiceWindow
		if slices.Contains(other.Judged, ip) {
			window = twiceController
		}
		w.takeContacts(d, other, ip)
		if other.MAC != "" && d.MAC != "" {
			if other.lost == nil || len(other.lost) > maxDeviceIPs {
				other.lost = map[string]time.Time{}
			}
			other.lost[ip] = now
			if at, before := d.lost[ip]; before && now.Sub(at) < window {
				d.UsedTwice, other.UsedTwice, twice = now, now, true
			}
		}
	}
	delete(d.lost, ip)
	d.IPs = slices.DeleteFunc(d.IPs, func(have string) bool { return have == ip })
	d.IPs = slices.Insert(d.IPs, 0, ip)
	w.byIP[ip], w.changed = d, w.changed || other != d
	if len(d.IPs) > maxDeviceIPs {
		w.dropAddress(d)
	}
	return twice
}

// find takes a name, an IP address or a hardware address.
func (w *deviceWatch) find(text string) *SeenDevice {
	text = strings.TrimSpace(text)
	if mac := normalizeMAC(text); mac != "" {
		return w.byMAC[mac]
	}
	if ip := normalizeIP(text); ip != "" {
		return w.byIP[ip]
	}
	return w.byName[strings.ToLower(text)]
}

// inside reports an address of the own network.
func (s *Shield) inside(address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || address == "255.255.255.255" {
		return false
	}
	if zone := s.zones.of(address); zone != "" {
		return zone != "internet" && zone != "external"
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLinkLocalUnicast()
}

// answered is false for a connection that only one side wanted. Anyone can knock
// at an address where nothing is.
func answered(event *core.SecurityEvent) bool {
	switch strings.ToUpper(getStringDetail(event, "state")) {
	case "S0", "REJ", "SH", "SHR", "RSTOS0", "RSTRH", "OTH":
		return false
	}
	switch strings.ToLower(getStringDetail(event, "action")) {
	case "block", "blocked", "drop", "dropped", "deny", "denied", "reject", "rejected":
		return false
	}
	return event.Details["bytes_in"] == nil || getIntDetail(event, "bytes_in") > 0
}

func sourceName(event *core.SecurityEvent) string {
	name := getStringDetail(event, "reported_by")
	if name == "" {
		name = event.Source
	}
	return strings.TrimPrefix(name, "collector:")
}

// noteSender adds the device that an event of its own is about. known is true
// when the list decides what is new.
func (s *Shield) noteSender(event *core.SecurityEvent) (known, isNew bool) {
	w := s.seen
	if w == nil {
		return false, false
	}
	f := deviceFacts{mac: normalizeMAC(getStringDetail(event, "mac_address")), name: getStringDetail(event, "device_id"),
		vendor: getStringDetail(event, "vendor"), model: getStringDetail(event, "model"), kind: getStringDetail(event, "device_type"),
		hostname: core.PlainText(getStringDetail(event, "hostname"), 200),
		firmware: getStringDetail(event, "firmware_version"), protocol: getStringDetail(event, "protocol"), source: sourceName(event), spoke: true}
	if s.inside(event.SourceIP) {
		f.ip = normalizeIP(event.SourceIP)
	}
	if groupMAC(f.mac) {
		f.mac = ""
	}
	w.mu.Lock()
	d, isNew, twice := w.note(f)
	w.mu.Unlock()
	s.tellFull()
	if twice {
		s.reportAddressTwice(event, f.ip, f.mac)
	}
	return d != nil, isNew
}

// handleSeenDevice takes what a network sensor says about a device: its address
// from DHCP or ARP, or its make and model. Laptops and phones are in these
// records too, so only what matters for them is checked.
func (s *Shield) handleSeenDevice(event *core.SecurityEvent) {
	plant := inZones(strings.ToLower(getStringDetail(event, "src_zone")), plantZones)
	ip, mac := normalizeIP(event.SourceIP), normalizeMAC(getStringDetail(event, "mac_address"))
	if d := s.declared; d != nil && (plant || d.byIP[ip] != nil || d.byMAC[mac] != nil) {
		s.checkDeclaredDevice(event)
	}
	known, isNew := s.noteSender(event)
	madeUp := len(mac) > 1 && strings.ContainsRune("26ae", rune(mac[1]))
	if s.seen == nil || madeUp && !plant { // phones change such an address all the time
		return
	}
	if !known && plant && ip+mac != "" { // the list is full
		_, isNew = s.plant.again("not in the full list "+cmp.Or(mac, ip), s.seen.keep)
	}
	s.seen.mu.Lock()
	young := s.seen.now().Sub(s.seen.since) < 24*time.Hour
	s.seen.mu.Unlock()
	if !isNew || young { // on its first day the list does not know anybody yet
		return
	}
	severity := core.SeverityLow
	if plant {
		severity = core.SeverityMedium
	}
	s.raiseEach(event, severity, "New Device On The Network",
		fmt.Sprintf("%s was not in the device list before (MAC %s, name %q, maker %q). 1sec devices shows it.", orUnknown(ip), orUnknown(mac), getStringDetail(event, "hostname"), cmp.Or(getStringDetail(event, "vendor"), s.makers.of(mac))),
		"new_device", severity.String(), strings.TrimSpace(ip+" "+mac), "devices")
}

// groupMAC is an address of many devices, or of none.
func groupMAC(mac string) bool {
	return mac == "00:00:00:00:00:00" || len(mac) > 1 && strings.ContainsRune("13579bdf", rune(mac[1]))
}

func (s *Shield) reportAddressTwice(event *core.SecurityEvent, ip, mac string) {
	if _, report := s.plant.again("address twice "+ip, 24*time.Hour); !report {
		return
	}
	severity, more := core.SeverityMedium, ""
	// Routers and firewalls in a pair share an address on purpose (VRRP, CARP, HSRP).
	if strings.HasPrefix(mac, "00:00:5e:00:0") || strings.HasPrefix(mac, "00:00:0c:07:ac") || strings.HasPrefix(mac, "00:05:73:a0:") {
		severity, more = core.SeverityLow, " This hardware address belongs to a pair of routers that share their address, unless somebody copied it."
	}
	observed := *event
	observed.ObservationOnly = true
	s.raiseAlert(&observed, severity, "Two Devices Use The Same Address",
		fmt.Sprintf("The IP address %s went back and forth between two hardware addresses within a short time, the last one is %s. Either two devices have the same setting, or one pretends to be the other to read its traffic. 1sec devices shows both.%s MITRE ATT&CK T1557.002.", ip, mac, more),
		"device_address_twice")
}

// DeviceRow is one device as the API shows it.
type DeviceRow struct {
	SeenDevice
	Zone        string `json:"zone,omitempty"`
	CardMaker   string `json:"card_maker,omitempty"` // by the hardware address, not what the device says
	Contacts    int    `json:"contact_count"`
	NewContacts int    `json:"new_contact_count"`
	Learning    bool   `json:"learning,omitempty"`
	Important   bool   `json:"important,omitempty"`
	// SilentSince is set when an important device is quiet for longer than usual.
	SilentSince time.Time `json:"silent_since,omitzero"`
	// Advice is set when advisories were compared with what the device says.
	Advice *DeviceAdvice `json:"advice,omitempty"`
}

// DeviceView answers the API.
type DeviceView struct {
	Devices   []DeviceRow `json:"devices"`
	Total     int         `json:"total"`
	NotKept   int64       `json:"not_kept"` // the list was full
	Since     time.Time   `json:"since"`
	LearnDays int         `json:"learn_contacts_days"`
	Problem   string      `json:"problem,omitempty"`
	// NotHeard are the words in important_devices of which no log shows a device.
	NotHeard []string `json:"important_not_heard,omitempty"`
	// Advised is true when the seen devices are compared with advisories.
	Advised       bool   `json:"advisories_compared,omitempty"`
	AdviceProblem string `json:"advisory_problem,omitempty"`
}

var (
	ErrNoDeviceList  = errors.New("the device list is off; set modules.iot_shield.settings.device_list: true and restart")
	ErrDeviceUnknown = errors.New("no device in the list has this name or address")
)

// Devices lists what was seen, the newest first. With a name or an address it
// gives one device with its contacts.
func (s *Shield) Devices(which string, limit int) (DeviceView, error) {
	w := s.seen
	if w == nil {
		return DeviceView{}, ErrNoDeviceList
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	view := DeviceView{Devices: []DeviceRow{}, Total: len(w.devices), NotKept: w.full, Since: w.since, LearnDays: int(w.learn / (24 * time.Hour)), Problem: w.problem}
	voices := map[*SeenDevice]*voice{}
	for word, v := range w.important {
		if d := w.find(word); d != nil && (voices[d] == nil || v.Silent) {
			voices[d] = v
		} else if d == nil {
			view.NotHeard = append(view.NotHeard, word)
		}
	}
	slices.Sort(view.NotHeard)
	if a := s.seenAdvice; a != nil {
		a.mu.Lock()
		view.Advised, view.AdviceProblem = true, a.problem
		if a.left > 0 && a.problem == "" {
			view.AdviceProblem = fmt.Sprintf("%d devices were not compared, because more than %d different products were seen", a.left, maxSeenProducts)
		}
		a.mu.Unlock()
	}
	list := w.devices
	if which != "" {
		d := w.find(which)
		if d == nil {
			return view, ErrDeviceUnknown
		}
		list = []*SeenDevice{d}
	}
	for _, d := range list {
		row := DeviceRow{SeenDevice: *d, CardMaker: s.makers.of(d.MAC), Contacts: len(d.Talks), Learning: w.learning(d)}
		row.IPs, row.Protocols, row.Sources, row.Talks, row.Judged, row.lost, row.heard = slices.Clone(d.IPs), slices.Clone(d.Protocols), slices.Clone(d.Sources), nil, nil, nil, nil
		row.Advised, row.Advice = nil, s.adviceFor(d, which != "")
		if len(d.IPs) > 0 {
			row.Zone = s.zones.of(d.IPs[0])
		}
		if v := voices[d]; v != nil {
			if row.Important = true; v.Silent {
				row.SilentSince = v.Last
			}
		}
		for _, t := range d.Talks {
			if t.New || t.FirstChange {
				row.NewContacts++
			}
			if which != "" {
				copied := *t
				copied.Codes = slices.Clone(t.Codes)
				row.Talks = append(row.Talks, &copied)
			}
		}
		view.Devices = append(view.Devices, row)
	}
	slices.SortStableFunc(view.Devices, func(a, b DeviceRow) int { return b.First.Compare(a.First) })
	if limit > 0 && len(view.Devices) > limit {
		view.Devices = view.Devices[:limit]
	}
	return view, nil
}

func (s *Shield) DeviceListStatus() DeviceListStatus {
	out := DeviceListStatus{}
	if s.zones != nil {
		out.ZonesByNumber = len(s.zones.networks)
	}
	w := s.seen
	if w == nil {
		return out
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out.Configured, out.Devices, out.NotKept, out.ContactsLost, out.KeptInMemory = true, len(w.devices), w.full, w.talkFull, w.file == ""
	out.Since, out.LastSaved, out.Problem = w.since, w.saved, w.problem
	out.LearnDays, out.KeepDays = int(w.learn/(24*time.Hour)), int(w.keep/(24*time.Hour))
	w.voiceCounts(&out)
	now := w.now()
	for _, d := range w.devices {
		if now.Sub(d.First) < 24*time.Hour {
			out.NewToday++
		}
		if w.learning(d) {
			out.Learning++
		}
		for _, t := range d.Talks {
			if t.New || t.FirstChange {
				out.NewContacts++
			}
		}
	}
	return out
}
