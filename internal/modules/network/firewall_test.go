package network

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const scanner, server, office, dc = "45.83.64.10", "8.8.4.4", "10.0.5.23", "10.0.0.10"

// packet is an event as the firewall readers write it.
func packet(action, source, dest, protocol, flags string, from, to int) *core.SecurityEvent {
	e := core.NewSecurityEvent("firewall", "network_connection", core.SeverityInfo, "")
	core.FirewallRecord{Firewall: "netfilter", Action: action, SourceIP: source, DestIP: dest, Protocol: protocol, TCPFlags: flags, SourcePort: from, DestPort: to}.Fill(e)
	e.Source = "collector:firewall"
	return e
}

func alertsFor(t *testing.T, feed func(func(*core.SecurityEvent))) []*core.Alert {
	t.Helper()
	cp := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, cp)
	defer g.Stop()
	feed(func(e *core.SecurityEvent) {
		if err := g.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	})
	return cp.alerts
}

func list(alerts []*core.Alert) string {
	var b strings.Builder
	for _, a := range alerts {
		fmt.Fprintf(&b, "\n  %s %s %s: %s", a.Severity, a.Type, a.Metadata["source_ip"], a.Description)
	}
	return b.String()
}

func scan(action, source, dest string, ports int) func(func(*core.SecurityEvent)) {
	return func(send func(*core.SecurityEvent)) {
		for port := 1; port <= ports; port++ {
			send(packet(action, source, dest, "tcp", "SYN", 40000+port, port))
		}
	}
}

func TestStoppedScans(t *testing.T) {
	for name, c := range map[string]struct {
		feed     func(func(*core.SecurityEvent))
		kind     string
		severity core.Severity
	}{
		"200 ports from the internet": {scan("block", scanner, server, 200), stoppedScan, core.SeverityMedium},
		"rejected instead of dropped": {scan("reject", scanner, server, 200), stoppedScan, core.SeverityMedium},
		"log without a verdict":       {scan("", scanner, server, 200), stoppedScan, core.SeverityMedium},
		"from a computer inside":      {scan("block", office, dc, 200), "vertical_scan", core.SeverityHigh},
		"without flags, from inside": {func(send func(*core.SecurityEvent)) {
			for port := 1; port <= 30; port++ {
				send(packet("block", office, dc, "tcp", "NONE", 40000, port))
			}
		}, "vertical_scan", core.SeverityHigh},
		"UDP": {func(send func(*core.SecurityEvent)) {
			for port := 1; port <= 30; port++ {
				send(packet("block", scanner, server, "udp", "", 53, port))
			}
		}, stoppedScan, core.SeverityMedium},
		"one service on many computers": {func(send func(*core.SecurityEvent)) {
			for host := 1; host <= 30; host++ {
				send(packet("block", scanner, fmt.Sprintf("8.8.4.%d", host), "tcp", "SYN", 40000, 23))
			}
		}, stoppedScan, core.SeverityMedium},
		"infected computer looks outside": {func(send func(*core.SecurityEvent)) {
			for host := 1; host <= 30; host++ {
				send(packet("block", office, fmt.Sprintf("8.8.4.%d", host), "tcp", "SYN", 40000, 2323))
			}
		}, "horizontal_scan", core.SeverityHigh},
	} {
		alerts := alertsFor(t, c.feed)
		if len(alerts) != 1 || alerts[0].Type != c.kind || alerts[0].Severity != c.severity {
			t.Errorf("%s: want one %s %s, got%s", name, c.severity, c.kind, list(alerts))
		} else if !alerts[0].ObservationOnly {
			t.Errorf("%s: a packet with an invented sender could block that address", name)
		}
	}
}

func TestScannerThatReachesAService(t *testing.T) {
	open := func(port int) func(func(*core.SecurityEvent)) {
		return func(send func(*core.SecurityEvent)) {
			send(packet("pass", scanner, server, "tcp", "SYN", 40000, port))
		}
	}
	both := func(parts ...func(func(*core.SecurityEvent))) []*core.Alert {
		return alertsFor(t, func(send func(*core.SecurityEvent)) {
			for _, part := range parts {
				part(send)
			}
		})
	}
	for name, alerts := range map[string][]*core.Alert{
		"scan first":    both(scan("block", scanner, server, 30), open(22), open(22)),
		"service first": both(open(22), scan("block", scanner, server, 30)),
	} {
		high := 0
		for _, a := range alerts {
			if a.Severity == core.SeverityHigh && a.Type == scanGotThrough && strings.Contains(a.Description, "port 22") {
				high++
			}
		}
		if high != 1 || len(alerts) != 2 {
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
	if alerts := both(scan("block", scanner, server, 30), open(443)); len(alerts) != 1 {
		t.Errorf("the web site is for everybody:%s", list(alerts))
	}
}

func TestOrdinaryStoppedPacketsStayQuiet(t *testing.T) {
	each := func(n int, make func(i int) *core.SecurityEvent) func(func(*core.SecurityEvent)) {
		return func(send func(*core.SecurityEvent)) {
			for i := range n {
				send(make(i))
			}
		}
	}
	for name, feed := range map[string]func(func(*core.SecurityEvent)){
		"late answers of a web server": each(300, func(i int) *core.SecurityEvent {
			return packet("block", "142.250.74.46", server, "tcp", []string{"ACK,FIN", "ACK,RST", "RST", "ACK"}[i%4], 443, 40000+i)
		}),
		"late answers of a name server": each(300, func(i int) *core.SecurityEvent {
			return packet("block", "1.1.1.1", server, "udp", "", 53, 20000+i)
		}),
		"late QUIC": each(300, func(i int) *core.SecurityEvent {
			return packet("block", "142.250.74.46", server, "udp", "", 443, 40000+i)
		}),
		"different strangers knock once": each(3000, func(i int) *core.SecurityEvent {
			return packet("block", fmt.Sprintf("45.%d.%d.9", i/250, i%250), server, "tcp", "SYN", 40000, []int{22, 23, 445, 3389}[i%4])
		}),
		"one stranger tries one door": each(500, func(i int) *core.SecurityEvent {
			return packet("block", scanner, server, "tcp", "SYN", 40000+i, 22)
		}),
		"a television announces itself": each(300, func(i int) *core.SecurityEvent {
			return packet("block", office, []string{"239.255.255.250", "224.0.0.251", "10.0.5.255"}[i%3], "udp", "", 40000, []int{1900, 5353, 137}[i%3])
		}),
		"a phone asks for an address": each(50, func(int) *core.SecurityEvent {
			return packet("block", "0.0.0.0", "255.255.255.255", "udp", "", 68, 67)
		}),
		"file sharing held back": each(300, func(i int) *core.SecurityEvent {
			return packet("block", office, fmt.Sprintf("45.9.%d.%d", i/250, i%250), "tcp", "SYN", 40000+i, 51413)
		}),
		"calls held back": each(300, func(i int) *core.SecurityEvent {
			return packet("block", office, fmt.Sprintf("45.9.%d.%d", i/250, i%250), "udp", "", 40000+i, 3478)
		}),
		"browsing held back": each(300, func(i int) *core.SecurityEvent {
			return packet("block", office, fmt.Sprintf("45.9.%d.%d", i/250, i%250), "tcp", "SYN", 40000+i, 443)
		}),
		"pings": each(300, func(i int) *core.SecurityEvent {
			return packet("block", scanner, fmt.Sprintf("8.8.4.%d", i%250), "icmp", "", 0, 0)
		}),
		"ordinary traffic of a log without a verdict": each(300, func(i int) *core.SecurityEvent {
			return packet("", office, dc, "tcp", "SYN", 40000+i, []int{53, 88, 135, 389, 445, 49152 + i}[i%6])
		}),
		"a strange port knocked at": each(50, func(i int) *core.SecurityEvent {
			return packet("block", scanner, server, "tcp", "SYN", 40000+i, 4444)
		}),
	} {
		if alerts := alertsFor(t, feed); len(alerts) != 0 {
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
}

func TestManyScannersGiveOneMoreNote(t *testing.T) {
	alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
		for i := range 60 {
			scan("block", fmt.Sprintf("45.83.64.%d", i+1), server, 25)(send)
		}
	})
	if len(alerts) != outsideAlerts || alerts[len(alerts)-1].Metadata["source_ip"] != nil && alerts[len(alerts)-1].Metadata["source_ip"] != "" {
		t.Errorf("%d alerts%s", len(alerts), list(alerts[len(alerts)-1:]))
	}
}

// The internet must not push out what happens inside, and what is forgotten is
// counted.
func TestStrangersDoNotHideAComputerInside(t *testing.T) {
	cp := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, cp)
	defer g.Stop()
	scan("block", office, dc, 15)(func(e *core.SecurityEvent) { _ = g.HandleEvent(e) })
	for i := range 6000 {
		_ = g.HandleEvent(packet("block", fmt.Sprintf("45.%d.%d.%d", i/62500, i/250%250, i%250+1), server, "tcp", "SYN", 40000, 22))
	}
	scan("block", office, dc, 30)(func(e *core.SecurityEvent) { _ = g.HandleEvent(e) })
	if len(cp.alerts) != 1 || cp.alerts[0].Type != "vertical_scan" {
		t.Errorf("%s", list(cp.alerts))
	}
	s := g.FirewallLogStatus()
	if s.Stopped != 6045 {
		t.Errorf("%+v", s)
	}
}

func TestListedAddressAtTheFirewall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.txt")
	writeFeed(t, path, scanner+"\n", time.Now())
	for action, want := range map[string]core.Severity{"block": core.SeverityLow, "pass": core.SeverityHigh} {
		g, cp, err := startWith(t, feedSettings(path))
		if err != nil {
			t.Fatal(err)
		}
		_ = g.HandleEvent(packet(action, scanner, server, "tcp", "SYN", 40000, 22))
		if len(cp.alerts) != 1 || cp.alerts[0].Severity != want {
			t.Errorf("%s:%s", action, list(cp.alerts))
		}
	}
}

// ufwLine is a line of the kernel, read the way the collector reads it.
func ufwLine(t *testing.T, verdict, in, out, source, dest string, from, to int, flags string) *core.SecurityEvent {
	t.Helper()
	line := fmt.Sprintf("2027-01-01T03:00:00+00:00 web1 kernel: [UFW %s] IN=%s OUT=%s SRC=%s DST=%s LEN=60 TTL=64 PROTO=TCP SPT=%d DPT=%d WINDOW=64240 RES=0x00 %s URGP=0", verdict, in, out, source, dest, from, to, flags)
	r, ok, _ := core.ReadFirewallLine(line)
	if !ok {
		t.Fatal("not read: " + line)
	}
	e := core.NewSecurityEvent("firewall", "network_connection", core.SeverityInfo, "")
	r.Fill(e)
	e.Source = "collector:firewall"
	return e
}

// UFW also writes down what the computer itself sends. That is no scan of it.
func TestOutgoingPacketsInTheFirewallLog(t *testing.T) {
	for name, c := range map[string]struct {
		make func(i int) *core.SecurityEvent
		want string
	}{
		"public server sends mail": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "AUDIT", "", "eth0", server, fmt.Sprintf("45.9.1.%d", i+1), 40000+i, 25, "SYN")
		}, ""},
		"private server sends mail": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "AUDIT", "", "eth0", office, fmt.Sprintf("45.9.1.%d", i+1), 40000+i, 25, "SYN")
		}, ""},
		"monitoring of many services": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "AUDIT", "", "eth0", server, "45.9.1.1", 40000+i, i+1, "SYN")
		}, ""},
		"allowed calls": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "ALLOW", "", "eth0", server, fmt.Sprintf("45.9.1.%d", i+1), 40000+i, 25, "SYN")
		}, ""},
		"answers to visitors": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "AUDIT", "", "eth0", server, "45.9.1.1", 22, 20000+i, "ACK SYN")
		}, ""},
		"scan of this server": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "AUDIT", "eth0", "", scanner, server, 40000+i, i+1, "SYN")
		}, stoppedScan},
		"scan through this router": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "AUDIT", "eth0", "eth1", scanner, dc, 40000+i, i+1, "SYN")
		}, stoppedScan},
		"computer inside, by a router": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "AUDIT", "eth1", "eth2", office, dc, 40000+i, i+1, "SYN")
		}, "vertical_scan"},
		"infected public server": {func(i int) *core.SecurityEvent {
			return ufwLine(t, "BLOCK", "", "eth0", server, fmt.Sprintf("45.9.1.%d", i+1), 40000+i, 23, "SYN")
		}, "horizontal_scan"},
	} {
		alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
			for i := range 60 {
				send(c.make(i))
			}
		})
		if c.want == "" && len(alerts) > 0 || c.want != "" && (len(alerts) != 1 || alerts[0].Type != c.want) {
			t.Errorf("%s: want %q, got%s", name, c.want, list(alerts))
		}
	}
}

// UFW writes a few packets of an open connection each minute. They are no calls
// on a timer.
func TestPacketsOfAnOpenConnectionAreNoTimer(t *testing.T) {
	alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
		for i := range 40 {
			e := ufwLine(t, "AUDIT", "", "eth0", office, "45.9.1.1", 40000, 8443, "ACK")
			e.Details["started_at"] = time.Now().Add(time.Duration(i-40) * 20 * time.Second).UTC().Format(time.RFC3339Nano)
			send(e)
		}
	})
	if len(alerts) > 0 {
		t.Error(list(alerts))
	}
}

func TestOneSweepIsOneAlert(t *testing.T) {
	for name, from := range map[string]string{"nobody answers": "S0", "some answer": "SF"} {
		alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
			for i := range 120 {
				state := "S0"
				if i%2 == 0 {
					state = from
				}
				send(conn(office, fmt.Sprintf("10.0.9.%d", i+1), "tcp", state, 445, 100, 100, 0))
			}
		})
		if len(alerts) != 1 || alerts[0].Severity != core.SeverityHigh {
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
	// A second service is another sweep.
	alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
		for i := range 30 {
			send(conn(office, fmt.Sprintf("10.0.9.%d", i+1), "tcp", "S0", 445, 0, 0, 0))
		}
		for i := range 60 {
			send(conn(office, fmt.Sprintf("10.0.8.%d", i+1), "tcp", "SF", 3389, 100, 100, 0))
		}
	})
	if len(alerts) != 2 {
		t.Errorf("two services:%s", list(alerts))
	}
}
