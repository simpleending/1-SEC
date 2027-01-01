package network

import (
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// Packets that a firewall wrote down. Every public address is tried all day, so
// a scan from the internet that the firewall stopped is worth one note and no
// alarm. The same scan from inside is a computer that looks around.

var stoppedAction = regexp.MustCompile(`(?i)^(block|drop|reject|deny|den(y|ied)|discard)(ed|ped)?$`)

// stoppedByFirewall reports a packet that never arrived.
func stoppedByFirewall(event *core.SecurityEvent) bool {
	return stoppedAction.MatchString(getStringDetail(event, "action"))
}

const (
	outsideAlerts  = 20        // notes about different outside addresses in an hour, then one for all
	lowPorts       = 32768     // from here up, file transfers and Windows services pick ports at random
	scannedLately  = time.Hour // how long a scan and an accepted connection belong together
	stoppedScan    = "stopped_scan"
	scanGotThrough = "scan_got_through"
)

// outsideScans has its own memory, so that the many addresses of the internet
// do not push out what the computers inside did.
type outsideScans struct {
	ports    *PortScanDetector
	slow     *slowScan
	scanned  *lru.Cache[string, time.Time] // outside addresses with a stopped scan
	accepted *lru.Cache[string, acceptedPacket]
	noted    *hourly

	stopped, logged, forgotten atomic.Int64
}

// FirewallLogStatus counts what came from firewall logs since the start.
type FirewallLogStatus struct {
	Stopped          int64 `json:"packets_stopped"`
	LoggedOnly       int64 `json:"packets_without_verdict"`
	HistoryForgotten int64 `json:"times_scan_history_was_shortened"`
}

// FirewallLogStatus adds up both lanes: most firewall logs only observe.
func (g *Guardian) FirewallLogStatus() FirewallLogStatus {
	s := FirewallLogStatus{}
	for _, lane := range []*Guardian{g, g.observations} {
		if lane != nil && lane.outside != nil {
			s.Stopped += lane.outside.stopped.Load()
			s.LoggedOnly += lane.outside.logged.Load()
			s.HistoryForgotten += lane.outside.forgotten.Load()
		}
	}
	return s
}

type acceptedPacket struct {
	at   time.Time
	dest string
	port int
}

func newOutsideScans() *outsideScans {
	o := &outsideScans{ports: NewPortScanDetector(), slow: newSlowScan(), noted: newHourly()}
	o.scanned, _ = lru.New[string, time.Time](8192)
	o.accepted, _ = lru.New[string, acceptedPacket](8192)
	return o
}

// checkFirewallRecord looks at a stopped or logged packet. It returns the event
// for the other connection rules, or nil when there is nothing more in it.
func (g *Guardian) checkFirewallRecord(event *core.SecurityEvent) *core.SecurityEvent {
	stopped, logged := stoppedByFirewall(event), getStringDetail(event, "firewall") != ""
	if !stopped && !logged || event.SourceIP == "" || event.DestIP == "" {
		return event
	}
	// Anyone can send a packet with somebody else's address.
	observed := *event
	observed.ObservationOnly = true
	event = &observed
	action := getStringDetail(event, "action")
	if stopped {
		g.outside.stopped.Add(1)
	} else if action == "" {
		g.outside.logged.Add(1)
	}
	// What the computer with the firewall sends itself has no interface that it
	// came in by. A public server is then the sender and no stranger.
	own := getStringDetail(event, "firewall") == "netfilter" && getStringDetail(event, "direction") == "out"
	fromOutside := onInternet(event.SourceIP) && !own
	if !stopped && action != "" { // it was let through
		if fromOutside && !onInternetPort(event) && newConnection(event) {
			g.scannerAccepted(event)
		}
		return event
	}
	if action == "" && (own || !fromOutside) {
		if !newConnection(event) {
			return nil // an answer, or a later packet of an open connection
		}
		if own { // UFW writes down all that is sent, so this is ordinary work
			return event
		}
	}
	// A log without a verdict also holds ordinary connections, and those use
	// high ports in large numbers.
	attempt := newConnection(event) && (stopped || getIntDetail(event, "dest_port") < lowPorts)
	if !fromOutside {
		if attempt && worthCounting(event) {
			g.handlePortScanEvent(event)
		}
		return event // a program that calls out on a timer is one, also when the firewall stops it
	}
	if attempt {
		verdict := noVerdict
		if stopped {
			verdict = wasStopped
		}
		g.outsideAttempt(event, verdict)
	}
	return nil
}

// What is known about the packets of a scan from outside.
const (
	wasStopped = "The firewall stopped it, so there is nothing to do."
	noVerdict  = "The firewall log does not say whether it was stopped. Check the rule that writes it."
	noAnswer   = "Nothing answered on these ports."
)

// newConnection leaves out late answers: servers go on sending to connections
// that the firewall has already forgotten, each time to another high port.
func newConnection(event *core.SecurityEvent) bool {
	port := getIntDetail(event, "dest_port")
	if port <= 0 {
		return false
	}
	flags := getStringDetail(event, "tcp_flags")
	switch strings.ToLower(getStringDetail(event, "protocol")) {
	case "tcp":
		return !strings.Contains(flags, "ACK") && !strings.Contains(flags, "RST")
	case "udp":
		from := getIntDetail(event, "src_port")
		return from == 0 || from >= 1024 || port < 1024
	}
	return false
}

// worthCounting leaves out what programs inside do when a firewall does not let
// them out: they try the same high port on very many computers.
func worthCounting(event *core.SecurityEvent) bool {
	if !onInternet(event.DestIP) {
		return true
	}
	port := getIntDetail(event, "dest_port")
	return strings.EqualFold(getStringDetail(event, "protocol"), "tcp") && (port < 1024 || attackedPorts[port])
}

// attackedPorts are services above 1023 that infected computers look for.
var attackedPorts = map[int]bool{1433: true, 1521: true, 2323: true, 2375: true, 3306: true, 3389: true, 5432: true, 5555: true, 5900: true, 5985: true, 5986: true, 6379: true, 7547: true, 8080: true, 9200: true, 11211: true, 27017: true, 37215: true}

// onInternetPort is a service that is meant for everybody.
func onInternetPort(event *core.SecurityEvent) bool {
	port := getIntDetail(event, "dest_port")
	return port == 80 || port == 443
}

func (g *Guardian) outsideAttempt(event *core.SecurityEvent, verdict string) {
	source, dest, port := event.SourceIP, event.DestIP, getIntDetail(event, "dest_port")
	result := g.outside.ports.Record(source, dest, port)
	if result.CoverageReduced {
		g.outside.forgotten.Add(1)
	}
	slow := g.outside.slow.record(source, dest, port)
	if !result.VerticalScan && !result.HorizontalScan && !slow {
		return
	}
	g.outside.scanned.Add(source, time.Now())
	if open, ok := g.outside.accepted.Get(source); ok && time.Since(open.at) < scannedLately {
		g.reportThrough(event, open)
	}
	if !g.once("stopped "+source, time.Hour) {
		return
	}
	what, severity := fmt.Sprintf("tried at least %d ports on %s in %s", result.PortCount, dest, result.TimeWindow), core.SeverityMedium
	if !result.VerticalScan && result.HorizontalScan {
		what = fmt.Sprintf("tried port %d on at least %d computers in %s", port, result.HostCount, result.TimeWindow)
	} else if !result.VerticalScan {
		what, severity = fmt.Sprintf("tried %d different services on %s within a day", slowScanPorts, dest), core.SeverityLow
	}
	where := "At The Firewall"
	if verdict == noAnswer {
		where = "From The Internet"
	}
	switch n := g.outside.noted.count("all"); {
	case n < outsideAlerts:
		g.raiseAlert(event, severity, "Port Scan "+where,
			fmt.Sprintf("%s %s. %s A sender can invent its address. MITRE ATT&CK T1595.001.", source, what, verdict), stoppedScan)
	case n == outsideAlerts:
		all := *event
		all.SourceIP = ""
		g.raiseAlert(&all, core.SeverityMedium, "Many Port Scans "+where,
			fmt.Sprintf("%d different addresses scanned this network within an hour. For the rest of this hour, further ones are kept as events without an alert. %s MITRE ATT&CK T1595.001.", outsideAlerts, verdict), stoppedScan)
	}
}

// scannerAccepted remembers what the firewall let an outside address reach.
func (g *Guardian) scannerAccepted(event *core.SecurityEvent) {
	open := acceptedPacket{time.Now(), event.DestIP, getIntDetail(event, "dest_port")}
	g.outside.accepted.Add(event.SourceIP, open)
	if at, ok := g.outside.scanned.Get(event.SourceIP); ok && time.Since(at) < scannedLately {
		g.reportThrough(event, open)
	}
}

func (g *Guardian) reportThrough(event *core.SecurityEvent, open acceptedPacket) {
	if !g.once("through "+event.SourceIP, 24*time.Hour) {
		return
	}
	g.raiseAlert(event, core.SeverityHigh, "Scanner Reached An Open Service",
		fmt.Sprintf("%s tried many ports. Most of them led nowhere, but it reached port %d on %s. Check whether this service must be open to the internet, and its sign-ins. MITRE ATT&CK T1595.001, T1133.",
			event.SourceIP, open.port, open.dest), scanGotThrough)
}
