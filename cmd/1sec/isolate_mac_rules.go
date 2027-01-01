package main

import (
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// The rules that macOS starts with ask every anchor below com.apple, so the
	// user's own rules need no change.
	pfIsolateAnchor = "com.apple/1sec_isolate"
	isolateEndLabel = "dev.1-sec.isolate-end"
	pfctlProgram    = "/sbin/pfctl"
)

type macIsolation struct {
	run    toolRunner
	folder string
	wait   func(time.Duration)
}

func (m macIsolation) limits() string {
	return "launchd ends it, also if 1-SEC is stopped or crashes. If the Mac sleeps at that time, it ends after waking up. A restart of the Mac ends it too."
}

// ready looks at the order of the rules. A rule with "quick" before our anchor would win.
func (m macIsolation) ready() error {
	out, err := m.run("", "pfctl", "-s", "rules")
	if err != nil {
		return fmt.Errorf("pfctl: %w: %s", err, shortLine(out, 300))
	}
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `anchor "com.apple/*"`) {
			return nil
		}
		if strings.HasPrefix(line, "pass ") && strings.Contains(line, " quick ") {
			return fmt.Errorf("a rule of this Mac lets traffic through before others are asked, so isolating would leave a hole: %s", shortLine(line, 200))
		}
	}
	return errors.New(`the packet filter of this Mac has no line anchor "com.apple/*", which its first /etc/pf.conf holds. Without it, no rule of 1-SEC is asked`)
}

func pfRules(p isolation) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("table <onesec_kept> persist { %s }", joined(p.kept))
	line("pass out quick inet proto udp from any port 68 to any port 67 no state")
	line("pass in quick inet proto udp from any port 67 to any port 68 no state")
	line("pass out quick inet6 proto udp from any port 546 to any port 547 no state")
	line("pass in quick inet6 proto udp from any port 547 to any port 546 no state")
	line("pass in quick inet proto icmp from any to any icmp-type 3 no state")
	line("pass in quick inet6 proto icmp6 from any to any icmp6-type { %s } no state", strings.Join(neighborIn, ", "))
	line("pass out quick inet6 proto icmp6 from any to any icmp6-type { %s } no state", strings.Join(neighborOut, ", "))
	for _, a := range p.engine {
		family := map[bool]string{true: "inet", false: "inet6"}[a.Addr().Is4()]
		line("pass out quick %s proto %s from any to %s port %d no state", family, a.protocol(), a.Addr(), a.Port())
		line("pass in quick %s proto %s from %s port %d to any no state", family, a.protocol(), a.Addr(), a.Port())
	}
	// Traffic of the kept addresses goes on to the user's own rules.
	line("block drop in quick on ! lo0 from ! <onesec_kept> to any")
	line("block drop out quick on ! lo0 from any to ! <onesec_kept>")
	return b.String()
}

func (m macIsolation) plist() string { return filepath.Join(m.folder, "isolate-end.plist") }

func isolateEndJob(seconds int) string {
	var words strings.Builder
	for _, word := range []string{pfctlProgram, "-a", pfIsolateAnchor, "-F", "rules"} {
		words.WriteString("\n    <string>" + html.EscapeString(word) + "</string>")
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>%s
  </array>
  <key>StartInterval</key>
  <integer>%d</integer>
</dict>
</plist>
`, isolateEndLabel, words.String(), seconds)
}

var pfToken = regexp.MustCompile(`(?m)^Token : (\d{1,20})\s*$`)

func (m macIsolation) tokenPath() string { return filepath.Join(m.folder, "isolate-pf-token") }

func (m macIsolation) apply(p isolation, now time.Time) error {
	if err := m.ready(); err != nil {
		return err
	}
	// First the end, then the isolation.
	if err := put(m.plist(), strings.NewReader(isolateEndJob(p.secondsLeft(now))), 0o644); err != nil {
		return err
	}
	_, _ = m.run("", "launchctl", "bootout", "system/"+isolateEndLabel)
	var out string
	var err error
	for range 5 { // launchd needs a moment to forget the old job
		if out, err = m.run("", "launchctl", "bootstrap", "system", m.plist()); err == nil {
			break
		}
		m.wait(time.Second)
	}
	if err != nil {
		return fmt.Errorf("launchctl bootstrap: %w: %s", err, shortLine(out, 300))
	}
	if out, err := m.run(pfRules(p), "pfctl", "-a", pfIsolateAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("pfctl: %w: %s", err, shortLine(out, 300))
	}
	info, err := m.run("", "pfctl", "-s", "info")
	if err != nil {
		return fmt.Errorf("pfctl: %w: %s", err, shortLine(info, 300))
	}
	if !strings.Contains(info, "Status: Enabled") {
		out, err := m.run("", "pfctl", "-E")
		if err != nil {
			return fmt.Errorf("pfctl -E: %w: %s", err, shortLine(out, 300))
		}
		if token := pfToken.FindStringSubmatch(out); token != nil { // to switch pf off again at the end
			if err := put(m.tokenPath(), strings.NewReader(token[1]), 0o600); err != nil {
				return err
			}
		}
	}
	// Open connections have a state, and pf does not ask the rules for them.
	if out, err := m.run("", "pfctl", "-F", "states"); err != nil {
		return fmt.Errorf("pfctl -F states: %w: %s", err, shortLine(out, 300))
	}
	return nil
}

func (m macIsolation) present() (bool, error) {
	out, err := m.run("", "pfctl", "-a", pfIsolateAnchor, "-s", "rules")
	if err != nil {
		return false, fmt.Errorf("pfctl: %w: %s", err, shortLine(out, 300))
	}
	return strings.Contains(out, "block drop"), nil
}

func (m macIsolation) remove() error {
	if out, err := m.run("", "pfctl", "-a", pfIsolateAnchor, "-F", "rules"); err != nil {
		return fmt.Errorf("pfctl: %w: %s", err, shortLine(out, 300))
	}
	_, _ = m.run("", "pfctl", "-a", pfIsolateAnchor, "-F", "Tables")
	_, _ = m.run("", "launchctl", "bootout", "system/"+isolateEndLabel) // it only removes the same rules again
	if data, err := os.ReadFile(m.tokenPath()); err == nil {
		if token := strings.TrimSpace(string(data)); pfToken.MatchString("Token : " + token) {
			_, _ = m.run("", "pfctl", "-X", token)
		}
		_ = os.Remove(m.tokenPath())
	}
	_ = os.Remove(m.plist())
	return nil
}
