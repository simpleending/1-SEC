package network

import (
	"regexp"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// fromNetworkSensor is a record of something that watches the network itself and
// reports every connection, also the ones that failed.
func fromNetworkSensor(event *core.SecurityEvent) bool {
	switch getStringDetail(event, "reported_by") {
	case "suricata", "zeek", "netflow", "vpc_flow":
		return true
	}
	return false
}

// neverOpened are the states of Zeek in which the server did not agree to talk.
// The reader of Suricata uses S0 and REJ too.
var neverOpened = regexp.MustCompile(`^(S0|REJ|SH|RSTOS0|RSTRH)$`)

// checkSensorConnection sorts out the connections that nobody answered. It
// returns the event for the other rules, or nil when that was all.
func (g *Guardian) checkSensorConnection(event *core.SecurityEvent) *core.SecurityEvent {
	if !fromNetworkSensor(event) || getStringDetail(event, "action") != "" || event.SourceIP == "" || event.DestIP == "" {
		return event
	}
	if !unanswered(event) {
		if onInternet(event.SourceIP) && !onInternetPort(event) && newConnection(event) {
			g.scannerAccepted(event)
		}
		return event
	}
	if onInternet(event.SourceIP) {
		if newConnection(event) {
			g.outsideAttempt(event, noAnswer)
		}
		if at, ok := g.outside.scanned.Get(event.SourceIP); !ok || time.Since(at) > scannedLately {
			g.checkHalfOpen(event)
		}
		return nil
	}
	if !onInternet(event.DestIP) {
		g.checkByContent(event)
		return nil
	}
	if newConnection(event) && worthCounting(event) {
		g.handlePortScanEvent(event)
	}
	return event // a program that calls a server which is gone still calls it on a timer
}

// startOf is when a connection began. Sensors write it down when it has ended.
func startOf(event *core.SecurityEvent) time.Time {
	now := time.Now()
	at, err := time.Parse(time.RFC3339Nano, getStringDetail(event, "started_at"))
	if err != nil || now.Sub(at) > 24*time.Hour || at.Sub(now) > 5*time.Minute {
		return now
	}
	return at
}
