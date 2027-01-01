package main

// This file has no build tag although it is about Windows: the name ends with
// "_rules", and the tests read its commands on every system.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"html"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const isolateRuleName = "1SEC-ISOLATE" // all rules have it, so one command removes them all

type windowsIsolation struct {
	run      toolRunner
	system   string // System32
	folder   string
	firewall func() error // why Windows Firewall would not use our rules
}

func (w windowsIsolation) limits() string {
	return "The Task Scheduler of Windows ends it, also if 1-SEC is stopped or crashes, and also at the next start of the computer. " +
		"If the Task Scheduler is switched off, it does not end by itself. Virtual machines, WSL and containers can have a network of their own that stays open."
}

func (w windowsIsolation) ready() error { return w.firewall() }

func (w windowsIsolation) netsh(args ...string) (string, error) {
	return w.run("", filepath.Join(w.system, "netsh.exe"), append([]string{"advfirewall", "firewall"}, args...)...)
}

func (w windowsIsolation) schtasks(args ...string) (string, error) {
	return w.run("", filepath.Join(w.system, "schtasks.exe"), args...)
}

// span is a range of addresses, both ends included.
type span struct{ first, last netip.Addr }

func (s span) String() string {
	if s.first == s.last {
		return s.first.String()
	}
	return s.first.String() + "-" + s.last.String()
}

func spanOf(p netip.Prefix) span {
	last := p.Masked().Addr().AsSlice()
	for bit := p.Bits(); bit < len(last)*8; bit++ {
		last[bit/8] |= 0x80 >> (bit % 8)
	}
	end, _ := netip.AddrFromSlice(last)
	return span{p.Masked().Addr(), end}
}

// In Windows Firewall a rule that blocks wins over one that allows. So the
// rules cannot say "all but these addresses"; they name all the others.
var (
	isolatedIPv4 = []span{{netip.MustParseAddr("1.0.0.0"), netip.MustParseAddr("126.255.255.255")}, {netip.MustParseAddr("128.0.0.0"), netip.MustParseAddr("223.255.255.255")}}
	isolatedIPv6 = []span{spanOf(netip.MustParsePrefix("64:ff9b::/96")), spanOf(netip.MustParsePrefix("2000::/3")), spanOf(netip.MustParsePrefix("fc00::/7")), spanOf(netip.MustParsePrefix("fe80::/10"))}
)

// outside gives what is left of the spans without the kept ranges, which are
// sorted and not nested.
func outside(spans []span, kept []netip.Prefix) (out []span) {
	for _, s := range spans {
		next, open := s.first, true
		for _, k := range kept {
			hole := spanOf(k)
			if hole.first.BitLen() != s.first.BitLen() || hole.last.Less(next) || s.last.Less(hole.first) {
				continue
			}
			if next.Less(hole.first) {
				out = append(out, span{next, hole.first.Prev()})
			}
			if !hole.last.Less(s.last) {
				open = false
				break
			}
			next = hole.last.Next()
		}
		if open {
			out = append(out, span{next, s.last})
		}
	}
	return out
}

func portsWithout(open []int) string {
	slices.Sort(open)
	var out []string
	next := 0
	add := func(last int) {
		switch {
		case last == next:
			out = append(out, strconv.Itoa(next))
		case last > next:
			out = append(out, strconv.Itoa(next)+"-"+strconv.Itoa(last))
		}
	}
	for _, port := range slices.Compact(open) {
		add(port - 1)
		next = port + 1
	}
	add(65535)
	return strings.Join(out, ",")
}

// windowsRules are the arguments after "add rule name=... action=block".
func windowsRules(p isolation) (rules [][]string) {
	byAddress := map[netip.Addr][]engineAddress{}
	var receivers []netip.Addr
	for _, a := range p.engine {
		if slices.ContainsFunc(p.kept, func(k netip.Prefix) bool { return k.Contains(a.Addr()) }) {
			continue // open anyway
		}
		if byAddress[a.Addr()] == nil {
			receivers = append(receivers, a.Addr())
		}
		byAddress[a.Addr()] = append(byAddress[a.Addr()], a)
	}
	for _, dir := range []string{"in", "out"} {
		for _, v4 := range []bool{true, false} {
			spans, client, kinds := isolatedIPv4, 68, []string{"icmpv4:8,any"}
			if !v4 {
				spans, client, kinds = isolatedIPv6, 546, []string{"icmpv6:128,any"}
			}
			kept := slices.Clone(p.of(v4))
			if dir == "out" { // answers of the receivers are not a new connection, so "in" needs nothing
				for _, a := range receivers {
					if a.Is4() == v4 {
						kept = append(kept, netip.PrefixFrom(a, a.BitLen()))
					}
				}
			}
			var words []string
			for _, s := range outside(spans, withoutNested(kept)) {
				words = append(words, s.String())
			}
			if len(words) == 0 {
				continue
			}
			others := "remoteip=" + strings.Join(words, ",")
			rules = append(rules, []string{"dir=" + dir, "protocol=tcp", others},
				[]string{"dir=" + dir, "protocol=udp", "localport=" + portsWithout([]int{client}), others})
			for _, kind := range append(kinds, "4", "41", "47", "50") { // ping and tunnels
				rules = append(rules, []string{"dir=" + dir, "protocol=" + kind, others})
			}
		}
	}
	for _, a := range receivers { // only the port that the engine uses stays open
		ports := map[string][]int{}
		for _, e := range byAddress[a] {
			ports[e.protocol()] = append(ports[e.protocol()], int(e.Port()))
		}
		for _, protocol := range []string{"tcp", "udp"} {
			rules = append(rules, []string{"dir=out", "protocol=" + protocol, "remoteport=" + portsWithout(ports[protocol]), "remoteip=" + a.String()})
		}
	}
	return rules
}

// isolateEndTask removes the rules at the end, at the next start of the
// computer, and later if the computer was off at the time.
func isolateEndTask(system string, ends time.Time) []byte {
	text := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Ends the isolation of this computer that "1sec isolate" started.</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>%s</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>5</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>advfirewall firewall delete rule name=%s</Arguments>
    </Exec>
  </Actions>
</Task>
`, ends.UTC().Format("2006-01-02T15:04:05Z"), html.EscapeString(system+`\netsh.exe`), isolateRuleName)
	var out bytes.Buffer
	out.Write([]byte{0xFF, 0xFE})
	_ = binary.Write(&out, binary.LittleEndian, utf16.Encode([]rune(strings.ReplaceAll(text, "\n", "\r\n"))))
	return out.Bytes()
}

func (w windowsIsolation) apply(p isolation, now time.Time) error {
	if err := w.ready(); err != nil {
		return err
	}
	// First the end, then the isolation. A later call only moves the end.
	file := filepath.Join(w.folder, "isolate-end.xml")
	if err := put(file, bytes.NewReader(isolateEndTask(w.system, p.ends)), 0o600); err != nil {
		return err
	}
	if out, err := w.schtasks("/create", "/tn", isolateRuleName, "/xml", file, "/f"); err != nil {
		return fmt.Errorf("the Task Scheduler did not take the end of the isolation: %w: %s", err, shortLine(out, 300))
	}
	if there, _ := w.present(); there {
		return nil
	}
	for _, rule := range windowsRules(p) {
		if out, err := w.netsh(append([]string{"add", "rule", "name=" + isolateRuleName, "action=block", "profile=any"}, rule...)...); err != nil {
			return fmt.Errorf("netsh, %s: %w: %s", strings.Join(rule[:2], " "), err, shortLine(out, 300))
		}
	}
	return nil
}

func (w windowsIsolation) present() (bool, error) {
	_, err := w.netsh("show", "rule", "name="+isolateRuleName) // fails if there is none
	return err == nil, nil
}

func (w windowsIsolation) remove() error {
	out, err := w.netsh("delete", "rule", "name="+isolateRuleName) // fails if there is none
	if there, _ := w.present(); there {
		return errors.Join(errors.New("the rules "+isolateRuleName+" are still in Windows Firewall: "+shortLine(out, 300)), err)
	}
	_, _ = w.schtasks("/delete", "/tn", isolateRuleName, "/f")
	return nil
}
