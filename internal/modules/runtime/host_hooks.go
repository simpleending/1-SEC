package runtime

// Watches the settings that make the kernel start a program with full rights.
// The command that writes one of them can end before anybody reads it. What it
// wrote stays.

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// hookFiles say when the kernel starts the program that each of them names.
var hookFiles = map[string]string{
	"/proc/sys/kernel/core_pattern": "when any program crashes",
	"/sys/kernel/uevent_helper":     "when a device changes",
}

// crashReporter matches the crash reporters of the system, and a program that
// does nothing, with which people turn crash files off.
var crashReporter = regexp.MustCompile(`^\|\s*(/usr)?/(bin/(false|true)|lib/systemd/systemd-coredump|share/apport/apport|libexec/abrt-hook-ccpp)(\s|$)`)

type changedHook struct {
	value string
	since time.Time // the last look that still saw the old value
}

type hostHooks struct {
	told    atomic.Int64 // when a command that writes such a setting raised an alert
	looked  time.Time
	values  map[string]string
	changed map[string]changedHook // wait one look for the alert of the command, which says more
}

// look returns what is new since the last look and not known by its command.
func (h *hostHooks) look(now time.Time, read func(path string, limit int64) ([]byte, error)) (found []string) {
	if h.values == nil {
		h.values, h.changed = map[string]string{}, map[string]changedHook{}
	}
	told := time.Unix(0, h.told.Load())
	for _, path := range slices.Sorted(maps.Keys(hookFiles)) {
		if c, waits := h.changed[path]; waits {
			delete(h.changed, path)
			if told.Before(c.since.Add(-2 * time.Second)) {
				found = append(found, fmt.Sprintf("%s now names %q. The system starts this program with full rights %s. The command that changed it was not seen. MITRE ATT&CK T1611.", path, truncate(cleanProcessText(c.value, 400), 200), hookFiles[path]))
			}
		}
		data, err := read(path, 4096)
		if err != nil {
			continue
		}
		value := strings.TrimSpace(string(data))
		old, seen := h.values[path]
		h.values[path] = value
		if seen && value != old && value != "" && (!strings.HasSuffix(path, "/core_pattern") || strings.HasPrefix(value, "|") && !crashReporter.MatchString(value)) {
			h.changed[path] = changedHook{value, h.looked}
		}
	}
	h.looked = now
	return found
}

func (w *Watcher) checkHostHooks(host string) {
	for _, text := range w.hooks.look(time.Now(), readBounded) {
		event := core.NewSecurityEvent(ModuleName, "container_escape", core.SeverityCritical, text)
		event.Source, event.ObservationOnly = processMonitorSource, true
		event.Details["host_id"] = host
		w.raiseAlert(event, core.SeverityCritical, "Kernel Was Told To Start A Foreign Program", text, "container_escape")
	}
}
