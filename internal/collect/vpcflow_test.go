package collect

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// vpc is a line in the standard format.
func vpc(source string, from int, dest string, to, protocol, bytes int, action string) string {
	now := time.Now().Unix()
	return fmt.Sprintf("2 123456789012 eni-0a1b2c3d %s %s %d %d %d 10 %d %d %d %s OK", source, dest, from, to, protocol, bytes, now-90, now-30, action)
}

func TestVPCFlowRecords(t *testing.T) {
	const own, guest = "10.0.1.5", "192.0.2.80"
	custom := "${version} ${vpc-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${tcp-flags} ${bytes} ${start} ${end} ${action} ${log-status} ${interface-id}"
	flags := func(source string, from int, dest string, to, flags, bytes int) string {
		now := time.Now().Unix()
		return fmt.Sprintf("5 vpc-1 %s %s %d %d 6 %d %d %d %d ACCEPT OK eni-1", source, dest, from, to, flags, bytes, now-90, now-30)
	}
	for name, c := range map[string]struct {
		lines []string
		want  string
	}{
		"visit":            {[]string{vpc(own, 50001, guest, 443, 6, 900, "ACCEPT"), vpc(guest, 443, own, 50001, 6, 70000, "ACCEPT")}, "network_connection 10.0.1.5>192.0.2.80:443 <nil> 900 70000 <nil>"},
		"answer first":     {[]string{vpc(guest, 443, own, 50001, 6, 70000, "ACCEPT"), vpc(own, 50001, guest, 443, 6, 900, "ACCEPT")}, "network_connection 10.0.1.5>192.0.2.80:443 <nil> 900 70000 <nil>"},
		"CloudWatch":       {[]string{"2027-01-01T00:00:00+00:00 eni-0a1b2c3d-all " + vpc(own, 50001, guest, 443, 6, 900, "ACCEPT"), "2027-01-01T00:00:00 " + vpc(guest, 443, own, 50001, 6, 70000, "ACCEPT")}, "network_connection 10.0.1.5>192.0.2.80:443 <nil> 900 70000 <nil>"},
		"JSON":             {[]string{`{"message":"` + vpc(guest, 50001, own, 22, 6, 60, "REJECT") + `"}`}, "network_connection 192.0.2.80>10.0.1.5:22 <nil> <nil> <nil> block"},
		"stopped":          {[]string{vpc(guest, 50001, own, 3389, 6, 60, "REJECT")}, "network_connection 192.0.2.80>10.0.1.5:3389 <nil> <nil> <nil> block"},
		"stopped answer":   {[]string{vpc(guest, 443, own, 50001, 6, 60, "REJECT")}, ""},
		"no answer":        {[]string{vpc(own, 50001, "10.0.1.9", 445, 6, 60, "ACCEPT")}, "network_connection 10.0.1.5>10.0.1.9:445 S0 <nil> <nil> <nil>"},
		"only the answer":  {[]string{vpc(guest, 443, own, 50001, 6, 60, "ACCEPT")}, "network_connection 10.0.1.5>192.0.2.80:443 <nil> <nil> <nil> <nil>"},
		"own format":       {[]string{custom, flags(own, 50001, guest, 8443, 3, 900), flags(guest, 8443, own, 50001, 19, 70000)}, "network_connection 10.0.1.5>192.0.2.80:8443 <nil> 900 70000 <nil>"},
		"refused":          {[]string{custom, flags(guest, 50001, own, 8443, 2, 60), flags(own, 8443, guest, 50001, 4, 40)}, "network_connection 192.0.2.80>10.0.1.5:8443 REJ 60 40 <nil>"},
		"next ten minutes": {[]string{custom, flags(own, 50001, guest, 443, 0, 900), flags(guest, 443, own, 50001, 0, 70000)}, "network_flow 10.0.1.5>192.0.2.80:443 <nil> 900 70000 <nil>"},
		"nothing":          {[]string{"2 123456789012 eni-1 - - - - - - - 1 2 - NODATA", "", vpcStandard}, ""},
	} {
		r := NewVPCFlowCollector("x", "")
		got := []string{}
		note := func(events []*core.SecurityEvent) {
			for _, e := range events {
				got = append(got, fmt.Sprintf("%s %s>%s:%v %v %v %v %v", e.Type, e.SourceIP, e.DestIP, e.Details["dest_port"], e.Details["state"], e.Details["bytes_out"], e.Details["bytes_in"], e.Details["action"]))
			}
		}
		for _, line := range c.lines {
			events, ok := r.read(line, time.Now())
			if !ok {
				t.Errorf("%s: %q is damaged", name, line)
			}
			note(events)
		}
		note(closed(r.joiner))
		if strings.Join(got, "|") != c.want {
			t.Errorf("%s: %q, not %q", name, got, c.want)
		}
	}
}

func TestDamagedVPCRecords(t *testing.T) {
	good := vpc("10.0.0.1", 50001, "10.0.0.2", 443, 6, 1, "ACCEPT")
	for _, line := range []string{"hello", good + " a b c", "{", `{"text":"x"}`, strings.Replace(good, "10.0.0.1", "10.0.0.999", 1),
		strings.Replace(good, " 50001 ", " 70000 ", 1), strings.Replace(good, " 443 6 ", " 443 tcp ", 1), strings.Repeat("x ", 5000)} {
		r := NewVPCFlowCollector("x", "")
		if events, ok := r.read(line, time.Now()); ok || len(events)+len(closed(r.joiner)) > 0 {
			t.Errorf("%.80q was accepted", line)
		}
	}
}

func FuzzVPCFlow(f *testing.F) {
	f.Add(vpcStandard + "\n" + vpc("10.0.0.1", 50001, "10.0.0.2", 443, 6, 1, "REJECT"))
	f.Add("srcaddr dstaddr\n10.0.0.1 10.0.0.2\nx srcaddr srcaddr dstaddr protocol\n- 10.0.0.1 10.0.0.1 10.0.0.1 6")
	f.Fuzz(func(t *testing.T, text string) {
		r := NewVPCFlowCollector("x", "")
		for line := range strings.Lines(text) {
			events, _ := r.read(line, time.Now())
			for _, e := range append(events, closed(r.joiner)...) {
				if net.ParseIP(e.SourceIP) == nil || net.ParseIP(e.DestIP) == nil {
					t.Fatalf("%q: %+v", line, e)
				}
			}
		}
	})
}

func TestVPCFileWithItsOwnFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flow.log")
	header := "srcaddr dstaddr dstport srcport protocol action log-status\n"
	appendTo(t, path, header+"10.0.0.1 10.0.0.2 1 50000 6 REJECT OK\n")
	_, events := eventsOf(t, core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "vpc_flow", LogPath: path}}})
	appendTo(t, path, "192.0.2.80 10.0.0.2 22 50000 6 REJECT OK\n")
	waitFor(t, "the line", func() bool { return len(events()) == 1 })
	if e := events()[0]; e.SourceIP != "192.0.2.80" || e.Details["dest_port"] != "22" || e.Details["reported_by"] != "vpc_flow" || !e.ObservationOnly {
		t.Fatalf("%+v", e)
	}
}
