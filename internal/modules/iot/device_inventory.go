package iot

// Opt-in operator device inventory. Reports how old the inventory and firmware
// are, what is missing, and which events do not fit it. It is the operator's
// statement about the network, not a scan of it.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	maxInventoryBytes       = 16 << 20
	maxInventoryDevices     = 10000
	maxInventoryRows        = 200 // device rows returned by one status call
	inventoryAlertInterval  = time.Hour
	inventoryAlertMemory    = 10000
	defaultInventoryMaxDays = 90
)

type declaredDevice struct {
	ID           string `json:"id"`
	IP           string `json:"ip"`
	MAC          string `json:"mac"`
	Vendor       string `json:"vendor"`
	Model        string `json:"model"`
	Firmware     string `json:"firmware_version"`
	FirmwareDate string `json:"firmware_date"`
	ObservedAt   string `json:"observed_at"`
	Source       string `json:"source"`

	firmwareDate, observedAt time.Time
	links                    advisoryLinks
}

func (d *declaredDevice) unknownFields() []string {
	var out []string
	for _, f := range []struct{ name, value string }{
		{"ip", d.IP}, {"mac", d.MAC}, {"vendor", d.Vendor}, {"model", d.Model}, {"firmware_version", d.Firmware},
		{"firmware_date", d.FirmwareDate}, {"observed_at", d.ObservedAt}, {"source", d.Source},
	} {
		if f.value == "" {
			out = append(out, f.name)
		}
	}
	return out
}

type declaredInventory struct {
	devices    []*declaredDevice
	byID, byIP map[string]*declaredDevice
	byMAC      map[string]*declaredDevice
	staleAfter time.Duration
	advisories *advisorySet // nil unless configured

	mu                                      sync.Mutex
	matched, unlisted, different, noAddress int64
	alerted                                 *lru.Cache[string, time.Time]
}

// DeviceInventoryStatus summarizes the operator's inventory. Unknown values are
// counted, never assumed to be good.
type DeviceInventoryStatus struct {
	Configured             bool
	Devices                int
	StaleAfter             time.Duration
	StaleDevices           int // observed_at older than StaleAfter
	UndatedDevices         int // observed_at missing or in the future
	OldestObservation      time.Time
	NewestObservation      time.Time
	FirmwareAgeKnown       int
	FirmwareAgeUnknown     int
	OldestFirmwareDays     int
	UnknownFields          map[string]int
	EventsMatched          int64
	EventsUnlisted         int64
	EventsDifferent        int64 // firmware differs
	EventsWithoutAddress   int64
	AdvisoriesConfigured   bool
	Advisories             int
	AdvisoriesDraftSkipped int
	AdvisoriesUnusable     int            // files that could not be used
	AdvisoryProblem        string         // the first of them
	AdvisoriesRead         time.Time      // when the files were last read
	AdvisoryStates         map[string]int // affected, fixed, not_affected, version_not_listed, unknown
	SimilarNamesIncomplete bool           // too many names to look for all similar ones
	Rows                   []DeviceStatus // affected devices first
	RowsOmitted            int
}

// DeviceStatus is one inventory entry. AdvisoryState covers only the CVEs named
// in the supplied advisories.
type DeviceStatus struct {
	ID              string
	Vendor          string
	Model           string
	FirmwareVersion string
	FirmwareAgeDays int // -1 when unknown
	ObservedAgeDays int // -1 when unknown
	UnknownFields   []string
	AdvisoryState   string // empty when no advisories are configured
	AdvisoryLinks   []AdvisoryLink
	LinksOmitted    int
	SimilarNames    []string // products of this maker with a name like this one; a hint, not a result
}

func textSetting(settings map[string]interface{}, key string) (string, error) {
	raw, set := settings[key]
	if !set {
		return "", nil
	}
	value, ok := raw.(string)
	if !ok || strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s must be a file or folder path", key)
	}
	return value, nil
}

func loadDeclaredInventory(settings map[string]interface{}) (*declaredInventory, error) {
	path, err := textSetting(settings, "device_inventory")
	if err != nil {
		return nil, err
	}
	advisoryPath, err := textSetting(settings, "csaf_advisories")
	if err != nil {
		return nil, err
	}
	days := defaultInventoryMaxDays
	if raw, set := settings["device_inventory_stale_days"]; set {
		value, ok := raw.(int)
		if f, isFloat := raw.(float64); isFloat && f >= 1 && f <= 3650 && f == float64(int(f)) {
			value, ok = int(f), true
		}
		if !ok || value < 1 || value > 3650 {
			return nil, errors.New("device_inventory_stale_days must be a whole number from 1 to 3650")
		}
		days = value
	}
	if path == "" {
		if advisoryPath != "" {
			if settings["device_list"] != true {
				return nil, errors.New("csaf_advisories needs device_inventory or device_list: true, which name the products to look up")
			}
			if _, err := advisoryFiles(advisoryPath); err != nil {
				return nil, fmt.Errorf("csaf_advisories: %w", err)
			}
		}
		return nil, nil
	}
	data, err := readBounded(path, maxInventoryBytes)
	if err != nil {
		return nil, fmt.Errorf("device_inventory: %w", err)
	}
	inv, err := parseDeclaredInventory(data)
	if err != nil {
		return nil, fmt.Errorf("device_inventory %s: %w", path, err)
	}
	inv.staleAfter = time.Duration(days) * 24 * time.Hour
	if advisoryPath != "" {
		if inv.advisories, err = linkAdvisories(advisoryPath, inv.devices); err != nil {
			return nil, fmt.Errorf("csaf_advisories: %w", err)
		}
	}
	return inv, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d MiB", path, limit>>20)
	}
	return bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), nil
}

func parseDeclaredInventory(data []byte) (*declaredInventory, error) {
	var file struct {
		Devices []*declaredDevice `json:"devices"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the inventory")
	}
	if len(file.Devices) == 0 || len(file.Devices) > maxInventoryDevices {
		return nil, fmt.Errorf("devices must list 1 to %d entries", maxInventoryDevices)
	}
	inv := &declaredInventory{devices: file.Devices, byID: map[string]*declaredDevice{},
		byIP: map[string]*declaredDevice{}, byMAC: map[string]*declaredDevice{}}
	inv.alerted, _ = lru.New[string, time.Time](inventoryAlertMemory)
	for n, d := range file.Devices {
		if d == nil {
			return nil, fmt.Errorf("device %d is empty", n+1)
		}
		for _, value := range []string{d.ID, d.IP, d.MAC, d.Vendor, d.Model, d.Firmware, d.FirmwareDate, d.ObservedAt, d.Source} {
			if len(value) > 256 || strings.TrimSpace(value) != value || strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }) {
				return nil, fmt.Errorf("device %d has a value with outer spaces, control characters or more than 256 bytes", n+1)
			}
		}
		if d.ID == "" || inv.byID[d.ID] != nil {
			return nil, fmt.Errorf("device %d needs a unique id", n+1)
		}
		inv.byID[d.ID] = d
		if d.IP == "" && d.MAC == "" {
			return nil, fmt.Errorf("device %q needs an ip or a mac", d.ID)
		}
		if d.IP != "" {
			ip := normalizeIP(d.IP)
			if ip == "" || inv.byIP[ip] != nil {
				return nil, fmt.Errorf("device %q needs a valid ip that no other device uses", d.ID)
			}
			inv.byIP[ip] = d
		}
		if d.MAC != "" {
			mac := normalizeMAC(d.MAC)
			if mac == "" || inv.byMAC[mac] != nil {
				return nil, fmt.Errorf("device %q needs a valid mac that no other device uses", d.ID)
			}
			inv.byMAC[mac] = d
		}
		var err error
		if d.FirmwareDate != "" {
			if d.firmwareDate, err = time.Parse(time.DateOnly, d.FirmwareDate); err != nil {
				if d.firmwareDate, err = time.Parse(time.RFC3339, d.FirmwareDate); err != nil {
					return nil, fmt.Errorf("device %q firmware_date must look like 2026-01-31 or an RFC 3339 time", d.ID)
				}
			}
		}
		if d.ObservedAt != "" {
			if d.observedAt, err = time.Parse(time.RFC3339, d.ObservedAt); err != nil {
				return nil, fmt.Errorf("device %q observed_at must be an RFC 3339 time", d.ID)
			}
		}
	}
	return inv, nil
}

func normalizeIP(text string) string {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return ""
	}
	return addr.Unmap().WithZone("").String()
}

func normalizeMAC(text string) string {
	mac, err := net.ParseMAC(text)
	if err != nil {
		return ""
	}
	return mac.String()
}

// ageDays returns -1 for a missing or future time: neither gives a usable age.
func ageDays(at, now time.Time) int {
	if at.IsZero() || at.After(now) {
		return -1
	}
	return int(now.Sub(at) / (24 * time.Hour))
}

// checkDeclaredDevice compares one reported device event with the inventory.
func (s *Shield) checkDeclaredDevice(event *core.SecurityEvent) {
	inv := s.declared
	if inv == nil {
		return
	}
	ip, mac := normalizeIP(event.SourceIP), normalizeMAC(getStringDetail(event, "mac_address"))
	if ip == "" && mac == "" {
		// Without an address the event may still name an inventory device.
		inv.count(&inv.noAddress)
		s.checkDeclaredFirmware(event, inv.byID[getStringDetail(event, "device_id")])
		return
	}
	byIP, byMAC := inv.byIP[ip], inv.byMAC[mac]
	problem := ""
	switch {
	case byIP == nil && byMAC == nil:
		problem = "no inventory entry has this address"
	case byIP != nil && byMAC != nil && byIP != byMAC:
		problem = fmt.Sprintf("the inventory lists the IP address for %q but the MAC address for %q", byIP.ID, byMAC.ID)
	case byIP == nil && ip != "" && byMAC.IP != "":
		problem = fmt.Sprintf("the inventory lists %q at IP address %s", byMAC.ID, byMAC.IP)
	case byMAC == nil && mac != "" && byIP.MAC != "":
		problem = fmt.Sprintf("the inventory lists %q with MAC address %s", byIP.ID, byIP.MAC)
	}
	if problem != "" {
		inv.count(&inv.unlisted)
		for _, d := range []*declaredDevice{byIP, byMAC} {
			if d != nil {
				event = event.WithNames("host", d.ID)
			}
		}
		s.raiseInventoryAlert(event, "address|"+ip+"|"+mac, "Device Address Not in Inventory",
			fmt.Sprintf("A device event came from IP %s, MAC %s: %s. This can be a new device, an address change or an outdated inventory.",
				orUnknown(ip), orUnknown(mac), problem), "device_not_in_inventory")
	} else {
		inv.count(&inv.matched)
	}
	device := byMAC
	if device == nil {
		device = byIP
	}
	if byIP != nil && byMAC != nil && byIP != byMAC {
		return // the event cannot be tied to one device
	}
	s.checkDeclaredFirmware(event, device)
}

func (s *Shield) checkDeclaredFirmware(event *core.SecurityEvent, device *declaredDevice) {
	reported := strings.TrimSpace(getStringDetail(event, "firmware_version"))
	if device == nil || device.Firmware == "" || reported == "" || sameVersion(reported, device.Firmware) == matchExact {
		return
	}
	s.declared.count(&s.declared.different)
	reported = fmt.Sprintf("%q", truncate(reported, 120))
	s.raiseInventoryAlert(event.WithNames("host", device.ID), "firmware|"+device.ID+"|"+reported, "Firmware Differs From Device Inventory",
		fmt.Sprintf("Device %q reports firmware %s but the inventory lists %q. Advisory links use the inventory version until the file is corrected.",
			device.ID, reported, device.Firmware), "device_inventory_firmware_difference")
}

func orUnknown(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}

func (inv *declaredInventory) count(counter *int64) {
	inv.mu.Lock()
	*counter++
	inv.mu.Unlock()
}

// raiseInventoryAlert reports each distinct difference at most once an hour. An
// inventory difference is a question for the owner, never a reason to block.
func (s *Shield) raiseInventoryAlert(event *core.SecurityEvent, key, title, description, alertType string) {
	inv, now := s.declared, time.Now()
	inv.mu.Lock()
	last, seen := inv.alerted.Get(key)
	repeat := seen && now.Sub(last) < inventoryAlertInterval
	if !repeat {
		inv.alerted.Add(key, now)
	}
	inv.mu.Unlock()
	if repeat {
		return
	}
	observed := *event
	observed.ObservationOnly = true
	s.raiseAlert(&observed, core.SeverityMedium, title, description, alertType)
}

func (s *Shield) DeviceInventoryStatus() DeviceInventoryStatus {
	if s.declared == nil {
		return DeviceInventoryStatus{}
	}
	return s.declared.status(time.Now())
}

func (inv *declaredInventory) status(now time.Time) DeviceInventoryStatus {
	out := DeviceInventoryStatus{Configured: true, Devices: len(inv.devices), StaleAfter: inv.staleAfter, UnknownFields: map[string]int{}}
	inv.mu.Lock()
	defer inv.mu.Unlock()
	out.EventsMatched, out.EventsUnlisted, out.EventsDifferent, out.EventsWithoutAddress = inv.matched, inv.unlisted, inv.different, inv.noAddress
	if inv.advisories != nil {
		out.AdvisoriesConfigured = true
		out.Advisories, out.AdvisoriesDraftSkipped = inv.advisories.loaded, inv.advisories.drafts
		out.AdvisoriesUnusable, out.AdvisoryProblem = inv.advisories.skipped, inv.advisories.problem
		out.AdvisoriesRead, out.SimilarNamesIncomplete = inv.advisories.read, inv.advisories.namesCut
		out.AdvisoryStates = map[string]int{}
	}
	rows := make([]DeviceStatus, 0, len(inv.devices))
	for _, d := range inv.devices {
		row := DeviceStatus{ID: d.ID, Vendor: d.Vendor, Model: d.Model, FirmwareVersion: d.Firmware,
			FirmwareAgeDays: ageDays(d.firmwareDate, now), ObservedAgeDays: ageDays(d.observedAt, now), UnknownFields: d.unknownFields()}
		for _, field := range row.UnknownFields {
			out.UnknownFields[field]++
		}
		if row.FirmwareAgeDays < 0 {
			out.FirmwareAgeUnknown++
		} else {
			out.FirmwareAgeKnown++
			out.OldestFirmwareDays = max(out.OldestFirmwareDays, row.FirmwareAgeDays)
		}
		if row.ObservedAgeDays < 0 {
			out.UndatedDevices++
		} else {
			if now.Sub(d.observedAt) > inv.staleAfter {
				out.StaleDevices++
			}
			if out.OldestObservation.IsZero() || d.observedAt.Before(out.OldestObservation) {
				out.OldestObservation = d.observedAt
			}
			if d.observedAt.After(out.NewestObservation) {
				out.NewestObservation = d.observedAt
			}
		}
		if inv.advisories != nil {
			row.AdvisoryState = d.links.state()
			row.AdvisoryLinks, row.LinksOmitted = d.links.rows, d.links.omitted
			row.SimilarNames = d.links.similar
			out.AdvisoryStates[row.AdvisoryState]++
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(a, b int) bool {
		return rows[a].AdvisoryState == statusAffected && rows[b].AdvisoryState != statusAffected
	})
	if len(rows) > maxInventoryRows {
		out.RowsOmitted = len(rows) - maxInventoryRows
		rows = rows[:maxInventoryRows:maxInventoryRows]
	}
	out.Rows = rows
	return out
}
