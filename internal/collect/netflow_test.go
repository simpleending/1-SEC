package collect

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// half is one direction in the tests.
type half struct {
	source, dest string
	bytes, flags int
	protocol     int
	start        time.Time
}

func put(b []byte, values ...any) []byte {
	for _, v := range values {
		switch v := v.(type) {
		case string:
			b = append(b, netip.MustParseAddr(v).AsSlice()...)
		case []byte:
			b = append(b, v...)
		default:
			b, _ = binary.Append(b, binary.BigEndian, v)
		}
	}
	return b
}

func ends(h half) (from, to netip.AddrPort) {
	return netip.MustParseAddrPort(h.source), netip.MustParseAddrPort(h.dest)
}

func packet5(now time.Time, sampling uint16, flows ...half) []byte {
	booted := now.Add(-time.Hour)
	b := put(nil, uint16(5), uint16(len(flows)), uint32(time.Hour.Milliseconds()), uint32(now.Unix()), uint32(0), uint32(1), uint16(0), sampling)
	for _, h := range flows {
		from, to := ends(h)
		at := uint32(h.start.Sub(booted).Milliseconds())
		b = put(b, from.Addr().String(), to.Addr().String(), "0.0.0.0", uint32(0), uint32(3), uint32(h.bytes), at, at+500, from.Port(), to.Port(), uint8(0), uint8(h.flags), uint8(h.protocol), make([]byte, 9))
	}
	return b
}

func set(id uint16, body []byte) []byte { return put(nil, id, uint16(len(body)+4), body) }

func packet9(now time.Time, source uint32, sets ...[]byte) []byte {
	b := put(nil, uint16(9), uint16(len(sets)), uint32(time.Hour.Milliseconds()), uint32(now.Unix()), uint32(1), source)
	for _, s := range sets {
		b = append(b, s...)
	}
	return b
}

func packetIPFIX(now time.Time, sets ...[]byte) []byte {
	size := 16
	for _, s := range sets {
		size += len(s)
	}
	b := put(nil, uint16(10), uint16(size), uint32(now.Unix()), uint32(1), uint32(7))
	for _, s := range sets {
		b = append(b, s...)
	}
	return b
}

func template(id uint16, fields ...uint16) []byte {
	b := put(nil, id, uint16(len(fields)/2))
	for _, f := range fields {
		b = put(b, f)
	}
	return b
}

var template9 = template(300, 8, 4, 12, 4, 7, 2, 11, 2, 4, 1, 6, 1, 1, 4, 22, 4, 21, 4)

func record9(now time.Time, h half) []byte { return recordUp(now.Add(-time.Hour), h) }

// recordUp counts from the start of the router, in 32 bits as a router does.
func recordUp(booted time.Time, h half) []byte {
	from, to := ends(h)
	at := uint32(h.start.Sub(booted).Milliseconds() & 0xffffffff)
	return put(nil, from.Addr().String(), to.Addr().String(), from.Port(), to.Port(), uint8(h.protocol), uint8(h.flags), uint32(h.bytes), at, at+500)
}

type counted map[string]int

func (c counted) add(kind string) { c[kind]++ }

const (
	laptop = "10.0.0.5:50001"
	site   = "192.0.2.80:443"
)

// closed flushes what waits for its other direction.
func closed(j *flowJoiner) []*core.SecurityEvent { return j.flush(time.Now().Add(time.Hour)) }

func checkWebVisit(t *testing.T, name string, events []*core.SecurityEvent) {
	t.Helper()
	if len(events) != 1 {
		t.Fatalf("%s: %d events", name, len(events))
	}
	e := events[0]
	if e.Type != "network_connection" || e.SourceIP != "10.0.0.5" || e.DestIP != "192.0.2.80" || e.Details["dest_port"] != 443 || e.Details["src_port"] != 50001 ||
		e.Details["bytes_out"] != 900 || e.Details["bytes_in"] != 70000 || e.Details["protocol"] != "tcp" || e.Details["state"] != nil {
		t.Errorf("%s: %s %s %s %v", name, e.Type, e.SourceIP, e.DestIP, e.Details)
	}
	at, err := time.Parse(time.RFC3339Nano, e.Details["started_at"].(string))
	if err != nil || time.Since(at) < 50*time.Second || time.Since(at) > 70*time.Second {
		t.Errorf("%s: began %v", name, e.Details["started_at"])
	}
}

func TestBothDirectionsAreOneConnection(t *testing.T) {
	now := time.Now()
	began := now.Add(-time.Minute)
	out, back := half{laptop, site, 900, 0x1b, 6, began}, half{site, laptop, 70000, 0x1b, 6, began.Add(20 * time.Millisecond)}
	v6 := template(301, 27, 16, 28, 16, 7, 2, 11, 2, 4, 1, 6, 2, 1, 8, 152, 8, 153, 8)
	from, to := ends(out)
	// IPFIX of softflowd with both directions in one record, and a name of any length.
	biflow := put(template(400, 8, 4, 12, 4, 7, 2, 11, 2, 4, 1, 6, 1, 1, 8, 152, 8, 153, 8, 82, 65535), uint16(0x8001), uint16(8), uint32(reverseEnterprise), uint16(0x8006), uint16(1), uint32(reverseEnterprise))
	binary.BigEndian.PutUint16(biflow[2:], 12)
	biRecord := put(nil, from.Addr().String(), to.Addr().String(), from.Port(), to.Port(), uint8(6), uint8(0x1b), uint64(900), uint64(began.UnixMilli()), uint64(now.UnixMilli()), uint8(4), []byte("eth0"), uint64(70000), uint8(0x1b))
	// IPFIX can count from the start of the router and say once when that was.
	start := set(3, put(nil, uint16(256), uint16(2), uint16(1), uint16(143), uint16(4), uint16(160), uint16(8)))
	started := func(at time.Time) []byte { return set(256, put(nil, uint32(1), uint64(at.UnixMilli()))) }
	longAgo := now.Add(-200 * 24 * time.Hour)
	for name, packets := range map[string][][]byte{
		"IPFIX, time of the router": {packetIPFIX(now, set(2, template9), start, started(now.Add(-time.Hour))), packetIPFIX(now, set(300, append(record9(now, out), record9(now, back)...)))},
		"IPFIX, router up for long": {packetIPFIX(now, set(2, template9), start, started(longAgo)), packetIPFIX(now, set(300, append(recordUp(longAgo, out), recordUp(longAgo, back)...)))},
		"version 5":                 {packet5(now, 0, out, back)},
		"answer first":              {packet5(now, 0, back), packet5(now, 0, out)},
		"version 9":                 {packet9(now, 1, set(0, template9)), packet9(now, 1, set(300, append(record9(now, out), record9(now, back)...)))},
		"template in the packet":    {packet9(now, 1, set(0, template9), set(300, append(append(record9(now, back), record9(now, out)...), 0, 0)))},
		"IPFIX, both in one":        {packetIPFIX(now, set(2, append(v6, biflow...)), set(400, biRecord))},
	} {
		r := newNetflowReader(func(kind string) { t.Errorf("%s: %s", name, kind) })
		var events []*core.SecurityEvent
		for _, p := range packets {
			got, ok := r.packet("192.0.2.1", p, now)
			if !ok {
				t.Errorf("%s: damaged", name)
			}
			events = append(events, got...)
		}
		checkWebVisit(t, name, events)
	}
}

func TestScanInFlowRecords(t *testing.T) {
	now := time.Now()
	r := newNetflowReader(func(string) {})
	states := map[string]int{}
	for port := range 60 {
		try := half{"10.0.0.66:40000", fmt.Sprintf("10.0.0.9:%d", port+1), 60, 0x02, 6, now}
		events, _ := r.packet("192.0.2.1", packet5(now, 0, try), now)
		switch {
		case port == 21: // open
			answer, _ := r.packet("192.0.2.1", packet5(now, 0, half{try.dest, try.source, 60, 0x12, 6, now}), now)
			events = append(events, answer...)
		case port%2 == 0: // refused
			answer, _ := r.packet("192.0.2.1", packet5(now, 0, half{try.dest, try.source, 40, 0x14, 6, now}), now)
			events = append(events, answer...)
		}
		for _, e := range events {
			states[fmt.Sprint(e.Details["state"])]++
		}
	}
	for _, e := range closed(r.joiner) {
		states[fmt.Sprint(e.Details["state"])]++
		if e.SourceIP != "10.0.0.66" || e.DestIP != "10.0.0.9" {
			t.Errorf("turned around: %s", e.Summary)
		}
	}
	if states["REJ"] != 30 || states["S0"] != 29 || states["<nil>"] != 1 {
		t.Fatalf("%v", states)
	}
}

func TestPartsOfOneConnection(t *testing.T) {
	now := time.Now()
	r := newNetflowReader(func(string) {})
	kinds := ""
	part := func(minutes, flags, bytes int, protocol int, server string) {
		at := now.Add(time.Duration(minutes) * time.Minute)
		events, _ := r.packet("192.0.2.1", packet5(at, 0, half{laptop, server, bytes, flags, protocol, at}, half{server, laptop, bytes, flags, protocol, at}), at)
		for _, e := range events {
			kinds += " " + e.Type
		}
	}
	part(-50, 0x12, 100, 6, site)
	part(-49, 0x18, 200, 6, site) // the router reports an open connection again and again
	part(-48, 0x18, 300, 6, site)
	part(-48, 0x18, 300, 6, site) // a second router on the way saw the same
	part(-47, 0, 400, 17, "192.0.2.90:4500")
	part(-46, 0, 500, 17, "192.0.2.90:4500") // a VPN
	part(-45, 0x18, 600, 6, "192.0.2.91:443")
	if kinds != " network_connection network_flow network_flow network_connection network_flow network_flow" {
		t.Fatal(kinds)
	}
}

func TestSampledFlowsSayNothingAboutTheRest(t *testing.T) {
	now := time.Now()
	one := half{laptop, site, 60, 0x02, 6, now} // one packet in a thousand was seen
	options := put(nil, uint16(310), uint16(4), uint16(4), uint16(1), uint16(4), uint16(34), uint16(4))
	for name, packets := range map[string][][]byte{
		"version 5": {packet5(now, 1000, one)},
		"version 9": {packet9(now, 1, set(1, options), set(310, put(nil, uint32(0), uint32(1000)))), packet9(now, 1, set(0, template9), set(300, record9(now, one)))},
	} {
		r := newNetflowReader(func(kind string) { t.Errorf("%s: %s", name, kind) })
		for _, p := range packets {
			if _, ok := r.packet("192.0.2.1", p, now); !ok {
				t.Errorf("%s: damaged", name)
			}
		}
		events := closed(r.joiner)
		if len(events) != 1 || events[0].Details["state"] != nil || events[0].Details["bytes_out"] != nil || events[0].Details["bytes_transferred"] != nil {
			t.Errorf("%s: %v", name, events[0].Details)
		}
	}
}

func TestDamagedFlowPackets(t *testing.T) {
	now := time.Now()
	good := packet9(now, 1, set(0, template9), set(300, record9(now, half{laptop, site, 9, 2, 6, now})))
	for name, data := range map[string][]byte{
		"empty":                 {},
		"text":                  []byte("<134>Jan  1 00:00:00 host sshd: Failed password"),
		"version 5, cut":        packet5(now, 0, half{laptop, site, 9, 2, 6, now})[:60],
		"version 5, many":       put(nil, uint16(5), uint16(65535), make([]byte, 20)),
		"version 9, cut":        good[:len(good)-5],
		"set of length 0":       packet9(now, 1, put(nil, uint16(256), uint16(0))),
		"template without size": packet9(now, 1, set(0, template(300, 8, 0))),
		"template too long":     packet9(now, 1, set(0, put(nil, uint16(300), uint16(65535)))),
		"template number":       packet9(now, 1, set(0, template(5, 8, 4))),
		"IPFIX, wrong length":   put(nil, uint16(10), uint16(9000), make([]byte, 12)),
	} {
		counts := counted{}
		if events, ok := newNetflowReader(counts.add).packet("192.0.2.1", data, now); ok || len(events) != 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// Records before their template are lost and counted. Another router cannot give it.
	counts := counted{}
	r := newNetflowReader(counts.add)
	_, _ = r.packet("192.0.2.1", packet9(now, 1, set(300, record9(now, half{laptop, site, 9, 2, 6, now}))), now)
	_, _ = r.packet("192.0.2.2", packet9(now, 1, set(0, template9)), now)
	_, _ = r.packet("192.0.2.1", packet9(now, 2, set(0, template9)), now)
	_, _ = r.packet("192.0.2.1", packet9(now, 1, set(300, record9(now, half{laptop, site, 9, 2, 6, now}))), now)
	if counts["waiting_for_template"] != 2 || len(closed(r.joiner)) != 0 {
		t.Fatalf("%v", counts)
	}
}

func TestFlowMemoryIsBounded(t *testing.T) {
	now := time.Now()
	r := newNetflowReader(func(string) {})
	for i := range maxFlowTemplates + 50 {
		_, _ = r.packet("192.0.2.1", packet9(now, uint32(i), set(0, template9)), now)
	}
	if r.templates.Len() != maxFlowTemplates {
		t.Fatalf("%d templates", r.templates.Len())
	}
	events := 0
	for i := range waitingFlows + 100 {
		got := r.joiner.add("x", halfFlow{pair: sensorPair{source: "10.0.0.1", dest: "10.0.0.2", sourcePort: 40000 + i%20000, destPort: 1 + i/20000, protocol: "tcp"}, flags: 2, start: now, end: now}, now)
		events += len(got)
	}
	if r.joiner.waiting.Len() != waitingFlows || events != 100 {
		t.Fatalf("%d wait, %d were sent on", r.joiner.waiting.Len(), events)
	}
}

func FuzzNetflow(f *testing.F) {
	now := time.Now()
	h := half{laptop, site, 9, 2, 6, now}
	f.Add(packet5(now, 0, h))
	f.Add(packet9(now, 1, set(0, template9), set(300, record9(now, h))))
	f.Add(packetIPFIX(now, set(2, template(400, 8, 4, 12, 4, 82, 65535)), set(400, put(nil, "10.0.0.1", "10.0.0.2", uint8(255), uint16(1), uint8(0)))))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := newNetflowReader(func(string) {})
		for range 2 {
			events, _ := r.packet("192.0.2.1", data, now)
			for _, e := range append(events, closed(r.joiner)...) {
				if net.ParseIP(e.SourceIP) == nil || net.ParseIP(e.DestIP) == nil || len(core.ValidateEvent(e)) > 0 {
					t.Fatalf("%+v", e)
				}
			}
		}
	})
}

func TestNetflowListener(t *testing.T) {
	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.LocalAddr().String()
	_ = free.Close()
	now := time.Now()
	began := now.Add(-time.Minute)
	visit := packet5(now, 0, half{laptop, site, 900, 0x1b, 6, began}, half{site, laptop, 70000, 0x1b, 6, began})
	source := core.CollectorConfig{Type: "netflow", Listen: address, Senders: []string{"192.0.2.1"}, Tag: "edge"}
	conn, err := net.Dial("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	m, events := eventsOf(t, core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{source}})
	_, _ = conn.Write(visit)
	waitFor(t, "the refusal", func() bool { return m.FileEvidence().Skipped["netflow other_sender"] == 1 })
	if m.StopAll(); len(events()) != 0 {
		t.Fatal("a stranger is heard")
	}

	source.Senders = append(source.Senders, "127.0.0.0/8")
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{source}}
	m, events = eventsOf(t, cfg)
	_, _ = conn.Write(visit)
	_, _ = conn.Write([]byte("noise"))
	waitFor(t, "the connection", func() bool { return len(events()) == 1 && m.FileEvidence().Skipped["netflow damaged"] == 1 })
	if e := events()[0]; e.Source != "collector:edge" || !e.ObservationOnly || e.Details["reported_by"] != "netflow" {
		t.Errorf("%+v", e)
	}
	if row := m.SourceCoverage(cfg, time.Now()).Rows[0]; row.Kind != "netflow" || row.Lines == nil || *row.Lines != 2 || *row.Unconfirmed != 1 {
		t.Errorf("%+v", row)
	}
	if kinds := m.RunningTypes(); len(kinds) != 1 || kinds[0] != "jsonlog" {
		t.Error(kinds)
	}
}

func TestNetflowSettings(t *testing.T) {
	router := []string{"192.0.2.1"}
	for name, c := range map[string]core.CollectorConfig{
		"no address":       {Type: "netflow", Senders: router},
		"no port":          {Type: "netflow", Listen: "0.0.0.0", Senders: router},
		"name":             {Type: "netflow", Listen: "router.example:2055", Senders: router},
		"port 0":           {Type: "netflow", Listen: ":0", Senders: router},
		"nobody":           {Type: "netflow", Listen: ":2055"},
		"everybody":        {Type: "netflow", Listen: ":2055", Senders: []string{"0.0.0.0/0"}},
		"wrong sender":     {Type: "netflow", Listen: ":2055", Senders: []string{"router"}},
		"file":             {Type: "netflow", Listen: ":2055", Senders: router, LogPath: "x"},
		"other type":       {Type: "zeek", LogPath: "x", Listen: ":2055"},
		"VPC without file": {Type: "vpc_flow"},
	} {
		if err := (core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{c}}).Validate(); err == nil || !strings.Contains(err.Error(), "collectors.sources[0]") {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := core.CollectorConfig{Type: "netflow", Listen: "[::]:2055", Senders: []string{"10.1.0.0/16", "2001:db8::1"}}
	if err := (core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{good}}).Validate(); err != nil {
		t.Fatal(err)
	}
}
