package iot

// Compares the devices of the device list with the same advisories as the own
// inventory. A device counts with what it says about itself: maker, model and
// version. Names must be exactly those of the advisory, as in csaf.go.

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxSeenProducts = 5000 // different products and versions in one reading
	// A device can say a new name each minute. Reading all advisories again takes
	// seconds, so it waits at least so long, and 50 times as long as it took.
	seenAdviceGap = 10 * time.Minute
)

// seenProduct is what a device says about itself.
type seenProduct struct{ vendor, model, firmware string }

// seenAdvice holds the results for the products in the device list.
type seenAdvice struct {
	path  string
	watch sync.WaitGroup

	mu      sync.Mutex
	links   map[seenProduct]advisoryLinks
	folder  string
	read    time.Time // the last reading
	took    time.Duration
	looked  time.Time // the last look at the folder
	left    int       // products above the limit
	problem string
	partial bool // some files were skipped, so a missing advisory may still be there
}

// DeviceAdvice is what the advisories say about one seen device.
type DeviceAdvice struct {
	State string `json:"state"`
	// Advisories are those that list this version as affected.
	Advisories []string       `json:"advisories,omitempty"`
	Links      []AdvisoryLink `json:"links,omitempty"` // only for one device
	Similar    []string       `json:"similar_names,omitempty"`
}

func newSeenAdvice(settings map[string]any) *seenAdvice {
	path, _ := textSetting(settings, "csaf_advisories")
	if path == "" {
		return nil
	}
	return &seenAdvice{path: path, links: map[seenProduct]advisoryLinks{}}
}

func (d *SeenDevice) product() (seenProduct, bool) {
	p := seenProduct{d.Vendor, d.Model, d.Firmware}
	return p, p.vendor != "" && p.model != "" && p.firmware != ""
}

// affectedBy are the advisories that list this version as affected, each once.
func (l *advisoryLinks) affectedBy() []string {
	var ids []string
	for _, row := range l.rows {
		if row.Status == statusAffected && !slices.Contains(ids, row.Advisory) {
			ids = append(ids, row.Advisory)
		}
	}
	return ids
}

// inInventory is true for a device that the owner described. The inventory
// already reports it, by the facts of the owner.
func (s *Shield) inInventory(d *SeenDevice) bool {
	inv := s.declared
	if inv == nil {
		return false
	}
	return d.MAC != "" && inv.byMAC[d.MAC] != nil || d.Name != "" && inv.byID[d.Name] != nil ||
		slices.ContainsFunc(d.IPs, func(ip string) bool { return inv.byIP[ip] != nil })
}

func (s *Shield) watchSeenAdvice(ctx context.Context) {
	s.lookAtSeenDevices(time.Now())
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.lookAtSeenDevices(now)
		}
	}
}

// lookAtSeenDevices reads the advisories when a device says something new about
// itself, or when the folder changed.
func (s *Shield) lookAtSeenDevices(now time.Time) {
	w, a := s.seen, s.seenAdvice
	products, unread := map[seenProduct]bool{}, false
	w.mu.Lock()
	a.mu.Lock()
	a.left = 0
	for _, d := range w.devices {
		p, known := d.product()
		if !known || products[p] || s.inInventory(d) {
			continue
		}
		if len(products) == maxSeenProducts {
			a.left++
			continue
		}
		products[p] = true
		if _, done := a.links[p]; !done {
			unread = true
		}
	}
	wait := max(seenAdviceGap, 50*a.took)
	due := unread && (a.read.IsZero() || now.Sub(a.read).Abs() >= wait)
	look := len(products) > 0 && now.Sub(a.looked).Abs() >= advisoryInterval
	a.mu.Unlock()
	w.mu.Unlock()
	if !due && !look {
		return
	}
	folder := ""
	files, err := advisoryFiles(a.path)
	if err == nil {
		folder = folderLook(files)
	}
	a.mu.Lock()
	a.looked = now
	same := folder == a.folder
	a.mu.Unlock()
	if err == nil && same && !due {
		return
	}
	var set *advisorySet
	devices := make(map[*declaredDevice]seenProduct, len(products))
	if err == nil {
		for p := range products {
			devices[&declaredDevice{Vendor: p.vendor, Model: p.model, Firmware: p.firmware}] = p
		}
		set, err = readAdvisories(a.path, slices.Collect(maps.Keys(devices)))
	}
	a.mu.Lock()
	a.read = now
	if err != nil { // the results stay, and the list says why they are old
		if a.problem != err.Error() {
			s.logger.Warn().Err(err).Msg("the advisories could not be compared with the seen devices; earlier results stay")
		}
		a.problem = err.Error()
		a.mu.Unlock()
		return
	}
	a.took, a.folder, a.problem, a.partial = time.Since(set.read), set.folder, "", set.skipped > 0
	if set.skipped > 0 {
		a.problem = fmt.Sprintf("%d advisory files were skipped. First problem: %s", set.skipped, set.problem)
	}
	a.links = make(map[seenProduct]advisoryLinks, len(devices))
	for d, p := range devices {
		a.links[p] = advisoryLinks{}
		if l := set.links[d]; l != nil {
			a.links[p] = *l
		}
	}
	a.mu.Unlock()
	s.tellSeenAdvice()
}

// tellSeenAdvice raises one alert for all devices that an advisory lists as
// affected and that were not told before. What was told is kept with the device.
func (s *Shield) tellSeenAdvice() {
	w, a := s.seen, s.seenAdvice
	var texts, names []string
	devices := 0
	w.mu.Lock()
	a.mu.Lock()
	for _, d := range w.devices {
		p, known := d.product()
		links, done := a.links[p]
		if !known || !done || s.inInventory(d) {
			continue
		}
		ids := links.affectedBy()
		fresh := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return slices.Contains(d.Advised, id) })
		if a.partial { // nothing is forgotten, or it would be told again with the next good file
			ids = slices.Concat(d.Advised, fresh)
		}
		if !slices.Equal(d.Advised, ids) {
			d.Advised, w.changed = ids, true
		}
		if len(fresh) == 0 {
			continue
		}
		if devices++; len(texts) < 10 {
			name := cmp.Or(d.Name, slices.Concat(d.IPs, []string{d.MAC})[0])
			more := ""
			if len(fresh) > 3 {
				more = fmt.Sprintf(" and %d more", len(fresh)-3)
				fresh = fresh[:3]
			}
			texts = append(texts, fmt.Sprintf("%q (%s %s, version %s: %s%s)", name, p.vendor, p.model, p.firmware, strings.Join(fresh, ", "), more))
			names = append(names, name)
		}
	}
	a.mu.Unlock()
	w.mu.Unlock()
	if devices == 0 {
		return
	}
	more := ""
	if devices > len(texts) {
		more = fmt.Sprintf(" and %d more", devices-len(texts))
	}
	event := core.NewSecurityEvent(ModuleName, "device_advisory_match", core.SeverityMedium, "seen devices listed as affected")
	event.ObservationOnly = true
	s.raiseAlert(event.WithNames("host", names...), core.SeverityMedium, "Seen Devices Listed as Affected",
		fmt.Sprintf("%d of the devices in your network logs say that they run a version that a vendor advisory lists as affected: %s%s. This is what the devices say about themselves, not a check of them. 1sec devices shows all of them.",
			devices, strings.Join(texts, "; "), more), "device_advisory_match")
}

// adviceFor fills the rows of 1sec devices. The caller holds the lock of the list.
func (s *Shield) adviceFor(d *SeenDevice, all bool) *DeviceAdvice {
	a := s.seenAdvice
	p, known := d.product()
	if a == nil || !known || s.inInventory(d) {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	links, done := a.links[p]
	if !done {
		return nil // not compared yet
	}
	out := &DeviceAdvice{State: links.state(), Advisories: links.affectedBy()}
	if all {
		out.Links, out.Similar = links.rows, links.similar
	}
	return out
}
