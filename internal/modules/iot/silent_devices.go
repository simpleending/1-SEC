package iot

// One alert when a device that the owner named as important stops talking. What
// a usual quiet time is comes from the last weeks, as for log sources in core.
// Laptops and phones come and go, so no other device is judged.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxImportant     = 500
	silentLearnDays  = 14 // two weekends
	silentActiveDays = 7
	silentForgetDays = 28
	silentLeast      = 6 * 60    // minutes
	sourceAlive      = time.Hour // a source without any event for so long says nothing
)

// voice is what is known about the talking of one important device. It belongs
// to the word in the settings, so a new device with the same address goes on.
type voice struct {
	First  time.Time            `json:"first_heard,omitzero"`
	Last   time.Time            `json:"last_heard,omitzero"`
	Days   map[string]int       `json:"days,omitempty"` // the longest quiet minutes that ended on a day
	By     map[string]time.Time `json:"by,omitempty"`   // the logs that it was in
	Quiet  int                  `json:"quiet_minutes"`  // while those logs went on
	Silent bool                 `json:"silent,omitempty"`
}

func loadImportant(settings map[string]any) (map[string]*voice, error) {
	raw, set := settings["important_devices"]
	if !set || raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if texts, isText := raw.([]string); isText {
		for _, text := range texts {
			list = append(list, text)
		}
		ok = true
	}
	if !ok || len(list) > maxImportant {
		return nil, fmt.Errorf("important_devices must be a list of at most %d names or addresses", maxImportant)
	}
	out := map[string]*voice{}
	for _, item := range list {
		text, _ := item.(string)
		if text = core.PlainText(strings.ToLower(strings.TrimSpace(text)), 200); text == "" {
			return nil, errors.New("important_devices must hold names, IP addresses or MAC addresses in quotes")
		}
		out[text] = &voice{}
	}
	return out, nil
}

// spoke is true when the far end of a connection answered. An order or a packet
// to a device that is gone must not look like a sign of life.
func spoke(event *core.SecurityEvent) bool {
	switch strings.ToUpper(getStringDetail(event, "state")) {
	case "SF", "S1", "S2", "S3", "RSTO", "RSTR":
		return true
	}
	return getIntDetail(event, "bytes_in") > 0
}

// sourceWorks remembers that a log goes on. Only the logs of important devices count.
func (w *deviceWatch) sourceWorks(source string) {
	if w == nil || len(w.important) == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, follow := w.sources[source]; follow {
		w.sources[source] = w.now()
	}
}

// limit is how many quiet minutes are still ordinary, or 0 while that is not known.
func (v *voice) limit(now time.Time) int {
	if v.First.IsZero() || now.Sub(v.First) < silentLearnDays*24*time.Hour || len(v.Days) < silentActiveDays {
		return 0
	}
	longest := 0
	for _, quiet := range v.Days {
		longest = max(longest, quiet)
	}
	return max(silentLeast, 2*longest)
}

// listened is true while every log that held the device lately goes on.
func (w *deviceWatch) listened(v *voice, now time.Time) bool {
	for source, at := range v.By {
		if v.Last.Sub(at) <= 24*time.Hour && now.Sub(w.sources[source]).Abs() > sourceAlive {
			return false
		}
	}
	return len(v.By) > 0
}

type silentDevice struct {
	word, name, address string
	last                time.Time
	limit               int
}

// checkVoices runs each minute and gives the devices that are silent now.
func (w *deviceWatch) checkVoices() (silent []silentDevice) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	oldest := now.AddDate(0, 0, -silentForgetDays).Format(time.DateOnly)
	today := now.Format(time.DateOnly)
	// Two words can name one device, and an address can go to another device.
	heardBy := map[*SeenDevice]map[string]time.Time{}
	for _, d := range w.marked {
		heardBy[d], d.heard, d.important = d.heard, nil, false
	}
	w.marked = w.marked[:0]
	follow := map[string]time.Time{}
	for word, v := range w.important {
		d := w.find(word)
		heard := false
		if d != nil {
			if !d.important {
				d.important = true // it keeps its place in a full list
				w.marked = append(w.marked, d)
			}
			for source, at := range heardBy[d] {
				if heard = true; v.By == nil {
					v.By = map[string]time.Time{}
				}
				if _, have := v.By[source]; have || len(v.By) < maxDeviceWords {
					v.By[source] = at
				}
				if at.After(v.Last) || v.Last.After(now) { // the clock can have been wrong
					v.Last = at
				}
			}
		}
		switch {
		case heard:
			if v.First.IsZero() || v.First.After(now) {
				v.First = now
			}
			if v.Days == nil {
				v.Days = map[string]int{}
			}
			quiet := v.Quiet
			if v.Silent { // a failure is not an ordinary quiet time
				quiet, v.Silent, w.changed = 0, false, true
			}
			v.Days[today], v.Quiet, w.moved = max(v.Days[today], quiet), 0, true
			for day := range v.Days {
				if day < oldest || day > today {
					delete(v.Days, day)
				}
			}
			for source, at := range v.By {
				if now.Sub(at) > silentForgetDays*24*time.Hour {
					delete(v.By, source)
				}
			}
		case !v.Silent && w.listened(v, now):
			v.Quiet++
			w.moved = true
			if limit := v.limit(now); limit > 0 && v.Quiet >= limit {
				v.Silent, w.changed = true, true
				s := silentDevice{word: word, last: v.Last, limit: limit}
				if d != nil {
					s.name = d.Name
					if len(d.IPs) > 0 {
						s.address = d.IPs[0]
					}
				}
				silent = append(silent, s)
			}
		}
		for source, at := range v.By {
			if last, have := w.sources[source]; have {
				at = last
			}
			follow[source] = at
		}
	}
	w.sources = follow
	slices.SortFunc(silent, func(a, b silentDevice) int { return strings.Compare(a.word, b.word) })
	return silent
}

func (s *Shield) tellSilent() {
	for _, d := range s.seen.checkVoices() {
		event := core.NewSecurityEvent(ModuleName, "device_silent", core.SeverityMedium, "an important device went silent")
		event.ObservationOnly = true
		event.Details["device"] = d.word
		where := d.word
		if d.address != "" && d.address != d.word {
			where += " (" + d.address + ")"
		}
		hours := fmt.Sprintf("%d hours", (d.limit+30)/60)
		s.raiseEach(event.WithNames("host", d.name, d.word), core.SeverityMedium, "An Important Device Went Silent",
			fmt.Sprintf("%s is on your list of important devices and was last heard on %s. For %s the logs that usually show it went on without it, which is at least twice its longest quiet time in the last weeks. It may be off, broken or unplugged, or somebody cut it off or changed its address. This alert comes once until the device is back.",
				where, d.last.Local().Format("2006-01-02 15:04"), hours),
			"device_silent", "silent", where, "devices")
	}
}

// voiceCounts sorts the important devices for the status.
func (w *deviceWatch) voiceCounts(out *DeviceListStatus) {
	now := w.now()
	for _, v := range w.important {
		out.Important++
		switch {
		case v.First.IsZero():
			out.ImportantNotHeard++
		case v.Silent:
			out.ImportantSilent++
		case v.limit(now) == 0:
			out.ImportantLearning++
		case !w.listened(v, now):
			out.ImportantNoLogs++
		}
	}
}
