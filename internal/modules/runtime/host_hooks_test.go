package runtime

import (
	"io/fs"
	"strings"
	"testing"
	"time"
)

func TestHostHookIsSeenWithoutItsCommand(t *testing.T) {
	const crash, device = "/proc/sys/kernel/core_pattern", "/sys/kernel/uevent_helper"
	files := map[string]string{crash: "|/usr/share/apport/apport -p%p\n"}
	h, now := &hostHooks{}, time.Now()
	look := func(path, value string) []string {
		t.Helper()
		if path != "" {
			files[path] = value
		}
		now = now.Add(2 * time.Second)
		return h.look(now, func(path string, _ int64) ([]byte, error) {
			if text, ok := files[path]; ok {
				return []byte(text), nil
			}
			return nil, fs.ErrNotExist
		})
	}
	expect := func(why, word string, found []string) {
		t.Helper()
		if word == "" && len(found) != 0 || word != "" && (len(found) != 1 || !strings.Contains(found[0], word)) {
			t.Errorf("%s: %q", why, found)
		}
	}
	expect("the first look", "", look("", ""))
	for _, usual := range []string{"core.%p\n", "|/bin/false\n", "|/usr/lib/systemd/systemd-coredump %P\n", "/var/crash/%e\n"} {
		expect(usual, "", look(crash, usual))
		expect(usual, "", look("", ""))
	}

	expect("waits for the command", "", look(crash, "|/tmp/x %P\n"))
	expect("put back at once", "/tmp/x", look(crash, "core.%p\n"))
	expect("told once", "", look("", ""))

	expect("waits for the command", "", look(crash, "|/usr/share/apport/../../../tmp/y\n"))
	expect("a path that only looks usual", "tmp/y", look("", ""))

	h.told.Store(now.UnixNano())
	expect("its command has an alert", "", look(crash, "|/tmp/z\n"))
	expect("its command has an alert", "", look("", ""))

	now = now.Add(time.Minute)
	expect("new file", "", look(device, "\n"))
	expect("waits for the command", "", look(device, "/tmp/helper\n"))
	expect("device hook", "/tmp/helper", look("", ""))
}

func TestHostHookAlert(t *testing.T) {
	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer func() { _ = w.Stop() }()
	w.hooks.values = map[string]string{}
	w.hooks.changed = map[string]changedHook{"/proc/sys/kernel/core_pattern": {value: "|/tmp/x", since: time.Now()}}
	w.checkHostHooks("host")
	if cp.count() != 1 || !cp.hasAlertType("container_escape") {
		t.Fatalf("%v", cp.alertTitles())
	}
}
