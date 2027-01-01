package network

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// conn is a connection as the readers of Suricata and Zeek write it.
func conn(source, dest, protocol, state string, port, sent, received int, ago time.Duration) *core.SecurityEvent {
	e := flow(source, dest)
	e.ObservationOnly, e.Source = true, "collector:zeek"
	for key, value := range map[string]any{"reported_by": "zeek", "sensor_log": "conn", "protocol": protocol, "state": state, "src_port": 50000, "dest_port": port,
		"bytes_out": sent, "bytes_in": received, "started_at": time.Now().Add(-ago).UTC().Format(time.RFC3339Nano)} {
		e.Details[key] = value
	}
	return e
}

func sensorEvent(kind, source, dest string, fields ...string) *core.SecurityEvent {
	e := core.NewSecurityEvent("zeek", kind, core.SeverityInfo, "")
	e.SourceIP, e.DestIP, e.ObservationOnly, e.Source = source, dest, true, "collector:zeek"
	e.Details["reported_by"] = "zeek"
	for i := 0; i < len(fields); i += 2 {
		e.Details[fields[i]] = fields[i+1]
	}
	return e
}

func TestSensorFindsAttacks(t *testing.T) {
	each := func(n int, make func(i int) *core.SecurityEvent) func(func(*core.SecurityEvent)) {
		return func(send func(*core.SecurityEvent)) {
			for i := range n {
				send(make(i))
			}
		}
	}
	for name, c := range map[string]struct {
		feed     func(func(*core.SecurityEvent))
		kind     string
		severity core.Severity
	}{
		"scan from inside, refused":   {each(200, func(i int) *core.SecurityEvent { return conn(office, dc, "tcp", "REJ", i+1, 0, 0, 0) }), "vertical_scan", core.SeverityHigh},
		"scan from inside, no answer": {each(200, func(i int) *core.SecurityEvent { return conn(office, dc, "tcp", "S0", i*100+1, 0, 0, 0) }), "vertical_scan", core.SeverityHigh},
		"scan from the internet":      {each(200, func(i int) *core.SecurityEvent { return conn(scanner, server, "tcp", "S0", i+1, 0, 0, 0) }), stoppedScan, core.SeverityMedium},
		"infected device looks for others": {each(40, func(i int) *core.SecurityEvent {
			return conn(office, fmt.Sprintf("8.8.%d.4", i), "tcp", "S0", 2323, 0, 0, 0)
		}), "horizontal_scan", core.SeverityHigh},
		"timed calls, records late and out of order": {each(20, func(i int) *core.SecurityEvent {
			return conn(office, scanner, "tcp", "SF", 8443, 300, 400, time.Duration((19-i)^1)*time.Minute)
		}), "c2_beaconing", core.SeverityHigh},
		"tunnel in lookups": {each(200, func(i int) *core.SecurityEvent {
			return sensorEvent("dns_query", office, dc, "domain", fmt.Sprintf("%x%xaq3zk9xw7vb2mn5tq8rj1hp4yd6fg0sc%d.t.evil-example.com", i*7919, i*104729, i), "query_type", "TXT")
		}), "dns_tunneling", core.SeverityCritical},
		"remote desktop from the internet": {each(50, func(int) *core.SecurityEvent { return sensorEvent("rdp_connection", scanner, dc) }), "internet_remote_access", core.SeverityHigh},
		"weak tickets for many services": {each(30, func(i int) *core.SecurityEvent {
			return sensorEvent("kerberos_event", office, dc, "ticket_type", "TGS", "auth_protocol", "kerberos", "username", "anna", "service_name", fmt.Sprintf("MSSQLSvc/db%d", i), "encryption_type", "rc4-hmac")
		}), "kerberoasting", core.SeverityCritical},
	} {
		alerts := slices.DeleteFunc(alertsFor(t, c.feed), func(a *core.Alert) bool { return a.Severity < core.SeverityMedium })
		if len(alerts) != 1 || alerts[0].Type != c.kind || alerts[0].Severity != c.severity {
			t.Errorf("%s: want one %s %s, got%s", name, c.severity, c.kind, list(alerts))
		} else if !alerts[0].ObservationOnly {
			t.Errorf("%s may lead to a block", name)
		}
	}
}

func TestSensorStaysQuiet(t *testing.T) {
	for name, feed := range map[string]func(send func(*core.SecurityEvent)){
		"browsing": func(send func(*core.SecurityEvent)) {
			for i := range 300 {
				send(conn(office, fmt.Sprintf("142.250.%d.%d", i%9, i), "tcp", "SF", 443, 2000+i*37%900, 90000+i*991, time.Duration(i*i%977)*time.Second))
				send(sensorEvent("tls_handshake", office, "142.250.1.1", "server_name", "www.example.com"))
				send(sensorEvent("network_request", office, "142.250.1.1", "dest_host", "www.example.com"))
				send(sensorEvent("dns_query", office, dc, "domain", fmt.Sprintf("www%d.example.com", i%7), "query_type", "A"))
			}
		},
		"a service that is switched off": func(send func(*core.SecurityEvent)) {
			for range 500 {
				send(conn(office, dc, "tcp", "REJ", 8080, 0, 0, 0))
			}
		},
		"logs sent without an answer": func(send func(*core.SecurityEvent)) {
			for i := range 300 {
				send(conn(office, dc, "udp", "S0", 514, 200+i*31%400, 0, time.Duration(i*i%977)*time.Second))
			}
		},
		"load balancer checks servers": func(send func(*core.SecurityEvent)) {
			for i := range 300 {
				send(conn(office, fmt.Sprintf("10.0.9.%d", i%10), "tcp", "RSTO", 80, 0, 0, time.Duration(i*i%977)*time.Second))
			}
		},
		"visitors of the web server": func(send func(*core.SecurityEvent)) {
			for i := range 2000 {
				send(conn(fmt.Sprintf("45.%d.%d.9", i/250, i%250), server, "tcp", "SF", 443, 900, 20000, 0))
			}
		},
		"single knocks from the internet": func(send func(*core.SecurityEvent)) {
			for i := range 2000 {
				send(conn(fmt.Sprintf("45.%d.%d.9", i/250, i%250), server, "tcp", "S0", []int{22, 23, 445}[i%3], 0, 0, 0))
			}
		},
		"file sync that finds nobody": func(send func(*core.SecurityEvent)) {
			for i := range 300 {
				send(conn(office, fmt.Sprintf("45.9.%d.9", i%250), "tcp", "S0", 51413, 0, 0, 0))
			}
		},
		"automation with SSH": func(send func(*core.SecurityEvent)) {
			for i := range 200 {
				send(sensorEvent("ssh_connection", office, fmt.Sprintf("10.0.9.%d", i), "auth_protocol", "ssh"))
			}
		},
		"file server": func(send func(*core.SecurityEvent)) {
			for i := range 100 {
				send(sensorEvent("smb_connection", fmt.Sprintf("10.0.5.%d", i), dc, "username", fmt.Sprintf("user%d", i), "auth_protocol", "ntlm"))
			}
		},
		"ordinary tickets": func(send func(*core.SecurityEvent)) {
			for i := range 100 {
				send(sensorEvent("kerberos_event", office, dc, "ticket_type", "TGS", "auth_protocol", "kerberos", "username", "anna", "service_name", fmt.Sprintf("cifs/fs%d", i), "encryption_type", "aes256-cts-hmac-sha1-96"))
			}
		},
		"pings": func(send func(*core.SecurityEvent)) {
			for i := range 300 {
				e := conn(office, dc, "icmp", "OTH", 0, 56, 56, time.Duration(i*i%977)*time.Second)
				delete(e.Details, "dest_port")
				send(e)
			}
		},
		// The runtime module shows what the tool found. This module says nothing more.
		"findings of the tool": func(send func(*core.SecurityEvent)) {
			for range 500 {
				e := sensorEvent("external_finding", scanner, server, "rule", "ET SCAN X")
				e.Severity = core.SeverityHigh
				send(e)
			}
		},
		"failed answers": func(send func(*core.SecurityEvent)) {
			for i := range 300 {
				send(sensorEvent("dns_response", office, dc, "domain", fmt.Sprintf("pc%d.corp.example.com", i%5), "response_code", "NXDOMAIN"))
			}
		},
	} {
		if alerts := alertsFor(t, feed); len(alerts) != 0 {
			if len(alerts) > 5 {
				alerts = alerts[:5]
			}
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
}

func TestSensorSeesTheScannerGetThrough(t *testing.T) {
	alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
		for port := 1; port <= 60; port++ {
			state, in := "S0", 0
			if port == 22 {
				state, in = "SF", 1500
			}
			send(conn(scanner, server, "tcp", state, port, in, in, 0))
		}
	})
	if len(alerts) != 2 || !strings.Contains(list(alerts), "reached port 22") || strings.Contains(list(alerts), "firewall") {
		t.Errorf("%s", list(alerts))
	}
}
