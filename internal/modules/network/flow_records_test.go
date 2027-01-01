package network

import (
	"fmt"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// routerFlow is a connection as the readers of NetFlow and VPC flow logs give it.
func routerFlow(kind, source, dest string, port int, more ...any) *core.SecurityEvent {
	e := sensorEvent("network_connection", source, dest)
	more = append([]any{"reported_by", kind, "dest_port", port, "src_port", 50001, "protocol", "tcp"}, more...)
	for i := 0; i < len(more); i += 2 {
		e.Details[more[i].(string)] = more[i+1]
	}
	return e
}

func TestAttacksInFlowRecords(t *testing.T) {
	for name, c := range map[string]struct {
		make func(i int) *core.SecurityEvent
		want string
	}{
		"ports of one computer, silent": {func(i int) *core.SecurityEvent { return routerFlow("netflow", office, dc, i+1, "state", "S0") }, "vertical_scan"},
		"ports of one computer, refused": {func(i int) *core.SecurityEvent {
			return routerFlow("vpc_flow", office, dc, i+1, "state", "REJ", "bytes_out", 60, "bytes_in", 40)
		}, "vertical_scan"},
		"one port of many computers": {func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, fmt.Sprintf("10.0.9.%d", i+1), 22, "state", "S0")
		}, "horizontal_scan"},
		"stopped by a security group": {func(i int) *core.SecurityEvent {
			return routerFlow("vpc_flow", "203.0.113.9", office, i+1, "action", "block", "firewall", "aws")
		}, "stopped_scan"},
		"call on a timer": {func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, "203.0.113.50", 8443, "src_port", 50000+i, "bytes_out", 300, "bytes_in", 200, "duration_ms", 100,
				"started_at", time.Now().Add(time.Duration(i-60)*time.Minute).UTC().Format(time.RFC3339Nano))
		}, "c2_beaconing"},
	} {
		alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
			for i := range 60 {
				send(c.make(i))
			}
		})
		found := 0
		for _, a := range alerts {
			if a.Type == c.want {
				found++
			}
			if !a.ObservationOnly {
				t.Errorf("%s: %s could block an address", name, a.Type)
			}
		}
		if found == 0 {
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
}

func TestOrdinaryFlowRecords(t *testing.T) {
	for name, make := range map[string]func(i int) *core.SecurityEvent{
		"browsing": func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, fmt.Sprintf("203.0.113.%d", i+1), 443, "bytes_out", 900, "bytes_in", 70000)
		},
		"only one direction": func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, fmt.Sprintf("203.0.113.%d", i+1), 443, "bytes_transferred", 90000)
		},
		"open connection, each minute": func(i int) *core.SecurityEvent {
			e := routerFlow("netflow", office, "203.0.113.50", 8443, "bytes_out", 300, "bytes_in", 200, "started_at", time.Now().Add(time.Duration(i-60)*time.Minute).UTC().Format(time.RFC3339Nano))
			e.Type = "network_flow"
			return e
		},
		"sampled": func(i int) *core.SecurityEvent { return routerFlow("netflow", office, dc, 445, "src_port", 50000+i) },
		"visitors of a web server": func(i int) *core.SecurityEvent {
			return routerFlow("vpc_flow", fmt.Sprintf("203.0.113.%d", i+1), office, 443, "bytes_out", 900, "bytes_in", 70000)
		},
		"a server that is down": func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, dc, 8080, "state", "S0", "src_port", 50000+i)
		},
		"file server": func(i int) *core.SecurityEvent {
			return routerFlow("vpc_flow", office, dc, 445, "src_port", 50000+i, "bytes_out", 5000, "bytes_in", 900000)
		},
		"pings": func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, dc, 0, "protocol", "icmp", "bytes_out", 84, "bytes_in", 84)
		},
		"time servers": func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, fmt.Sprintf("203.0.113.%d", i%4+1), 123, "protocol", "udp", "src_port", 123, "bytes_out", 76, "bytes_in", 76)
		},
		"printers that get a job": func(i int) *core.SecurityEvent {
			return routerFlow("netflow", office, fmt.Sprintf("10.0.9.%d", i%5+1), 9100, "bytes_out", 90000, "bytes_in", 200)
		},
		"one stopped packet each": func(i int) *core.SecurityEvent {
			return routerFlow("vpc_flow", fmt.Sprintf("203.0.113.%d", i+1), office, 23, "action", "block", "firewall", "aws")
		},
	} {
		if alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
			for i := range 60 {
				send(make(i))
			}
		}); len(alerts) > 0 {
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
}
