package runtime

// The USB watch reports removable storage that is connected while the engine
// runs. It only looks: it reads no file on the device and blocks nothing.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxStorageDevices = 64
	maxStorageAlerts  = 30 // in one hour
)

var storagePoll = 5 * time.Second

// storageDevice is one removable disk. Its texts come from the device itself,
// so they are cleaned and cut before use.
type storageDevice struct {
	slot      string // where the system shows it: sdb, disk2 or a volume
	bus       string
	vendorID  string // USB number, on Linux
	productID string
	vendor    string
	product   string
	volume    string // the only name macOS gives
	serial    string // never stored or shown; only its hash
}

// USBWatchStatus says what the watch sees.
type USBWatchStatus struct {
	State          string `json:"state"` // starting, watching, degraded or stopped
	DevicesPresent int    `json:"devices_present"`
	Reported       int    `json:"reported"`
	Allowed        int    `json:"allowed"`
	NotReported    int    `json:"not_reported"` // over the limit of alerts in an hour
	NotChecked     int    `json:"not_checked"`  // over the limit of devices
	FailedChecks   int    `json:"failed_checks"`
}

type usbSettings struct {
	enabled bool
	allowed map[string]bool
}

func parseUSBSettings(settings map[string]any) (usbSettings, error) {
	var out usbSettings
	if raw, set := settings["usb_watch"]; set {
		enabled, ok := raw.(bool)
		if !ok {
			return out, errors.New("usb_watch must be true or false")
		}
		out.enabled = enabled
	}
	allowed, err := core.TextListSetting(settings, "usb_allowed")
	if err != nil {
		return out, err
	}
	out.allowed = map[string]bool{}
	for _, entry := range allowed {
		if !strings.Contains(entry, ":") {
			return out, fmt.Errorf("usb_allowed: %q is not an entry; copy the allow_as value of an alert", entry)
		}
		out.allowed[strings.ToLower(entry)] = true
	}
	if out.enabled && !usbSupported {
		return out, errors.New("usb_watch is available on Linux, Windows and macOS only")
	}
	return out, nil
}

// ValidateUSBSettings checks the settings without looking at any device.
func ValidateUSBSettings(settings map[string]any) error {
	_, err := parseUSBSettings(settings)
	return err
}

func storageText(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	runes := []rune(strings.Join(strings.Fields(s), " "))
	return string(runes[:min(len(runes), 64)])
}

func (d storageDevice) serialHash() string {
	serial := strings.TrimSpace(d.serial)
	if serial == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(serial))
	return hex.EncodeToString(sum[:8])
}

func (d storageDevice) model() string {
	vendor, product := d.vendorID, d.productID
	if vendor == "" && product == "" {
		vendor, product = storageText(d.vendor), storageText(d.product)
	}
	if vendor == "" && product == "" {
		return "volume:" + storageText(d.volume)
	}
	return strings.ToLower(vendor + ":" + product)
}

// allowAs is the entry for usb_allowed that names this device most exactly.
func (d storageDevice) allowAs() string {
	if hash := d.serialHash(); hash != "" {
		return d.model() + ":" + hash
	}
	return d.model()
}

func (d storageDevice) allowedBy(list map[string]bool) bool {
	hash := d.serialHash()
	return list[strings.ToLower(d.allowAs())] || list[strings.ToLower(d.model())] || hash != "" && list["serial:"+hash]
}

func (d storageDevice) key() string { return d.slot + "\x00" + d.allowAs() }

type usbWatch struct {
	settings usbSettings
	list     func() ([]storageDevice, error)
	report   func(storageDevice, core.Severity)

	present  map[string]bool // nil until the first successful check
	hour     time.Time
	thisHour int

	mu     sync.Mutex
	status USBWatchStatus
}

func newUSBWatch(settings usbSettings, list func() ([]storageDevice, error), report func(storageDevice, core.Severity)) *usbWatch {
	return &usbWatch{settings: settings, list: list, report: report, status: USBWatchStatus{State: "starting"}}
}

// check compares what is there with the last check. What the first one finds
// was there before and is not reported.
func (u *usbWatch) check(now time.Time) {
	devices, err := u.list()
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		u.status.State, u.status.FailedChecks = "degraded", u.status.FailedChecks+1
		return
	}
	if len(devices) > maxStorageDevices {
		u.status.NotChecked += len(devices) - maxStorageDevices
		devices = devices[:maxStorageDevices]
	}
	present := make(map[string]bool, len(devices))
	for _, d := range devices {
		key := d.key()
		if present[key] {
			continue // another volume of the same disk
		}
		present[key] = true
		if u.present == nil || u.present[key] {
			continue
		}
		if d.allowedBy(u.settings.allowed) {
			u.status.Allowed++
			continue
		}
		if now.Sub(u.hour) >= time.Hour {
			u.hour, u.thisHour = now, 0
		}
		if u.thisHour >= maxStorageAlerts {
			u.status.NotReported++
			continue
		}
		u.thisHour++
		u.status.Reported++
		severity := core.SeverityLow
		if len(u.settings.allowed) > 0 { // the owner said which ones to expect
			severity = core.SeverityMedium
		}
		u.report(d, severity)
	}
	u.present = present
	u.status.State, u.status.DevicesPresent = "watching", len(present)
}

func (u *usbWatch) run(ctx context.Context) {
	ticker := time.NewTicker(storagePoll)
	defer ticker.Stop()
	for {
		u.check(time.Now())
		select {
		case <-ctx.Done():
			u.mu.Lock()
			u.status.State = "stopped"
			u.mu.Unlock()
			return
		case <-ticker.C:
		}
	}
}

func (u *usbWatch) snapshot() USBWatchStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

func (w *Watcher) reportStorage(d storageDevice, severity core.Severity) {
	name := strings.TrimSpace(storageText(d.vendor) + " " + storageText(d.product))
	if name == "" {
		name = storageText(d.volume)
	}
	if name == "" {
		name = "a device without a name"
	}
	description := fmt.Sprintf("Removable storage was connected: %s (%s). To stop these alerts for this device, add \"%s\" to usb_allowed.",
		name, storageText(d.slot), d.allowAs())
	event := core.NewSecurityEvent(ModuleName, "removable_storage_connected", severity, description)
	event.Source = "runtime_usb_watch"
	event.ObservationOnly = true
	for key, value := range map[string]string{
		"device": storageText(d.slot), "bus": d.bus, "vendor_id": d.vendorID, "product_id": d.productID,
		"vendor": storageText(d.vendor), "product": storageText(d.product), "volume": storageText(d.volume),
		"serial_hash": d.serialHash(), "allow_as": d.allowAs(),
	} {
		if value != "" {
			event.Details[key] = value
		}
	}
	if w.bus != nil {
		_ = w.bus.PublishEvent(event)
	}
	alert := core.NewAlert(event, "Removable Storage Connected", description)
	for key, value := range event.Details {
		alert.Metadata[key] = value
	}
	runtimeResponseEvidence(alert, event)
	alert.Mitigations = getRuntimeMitigations("removable_storage_connected")
	if w.pipeline != nil {
		w.pipeline.Process(alert)
	}
}
