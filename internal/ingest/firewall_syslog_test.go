package ingest

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	relay    = "192.0.2.254" // the firewall, which sends the line
	ufwBlock = "[12345.678901] [UFW BLOCK] IN=eth0 OUT= MAC=02:42:ac:11:00:02:02:42:0a:00:00:01:08:00 SRC=203.0.113.77 DST=198.51.100.20 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=54321 DF PROTO=TCP SPT=51544 DPT=23 WINDOW=64240 RES=0x00 SYN URGP=0 "
	pfBlock  = "5,,,1000000103,igb0,match,block,in,4,0x0,,52,54321,0,DF,6,tcp,60,203.0.113.77,198.51.100.20,51544,23,0,S,3210987654,,64240,,mss;sackOK;TS"
)

func syslogEvent(line string) *core.SecurityEvent {
	return NewSyslogServer(&core.SyslogConfig{}, nil, zerolog.Nop()).messageEvent(line, relay)
}

func TestFirewallLinesBySyslog(t *testing.T) {
	for name, line := range map[string]string{
		"UFW, rsyslog":             "<4>Jan  1 03:00:00 web1 kernel: " + ufwBlock,
		"UFW, RFC 5424":            "<4>1 2027-01-01T03:00:00.1Z web1 kernel - - - " + ufwBlock,
		"no computer name":         "<4>Jan  1 03:00:00 kernel: " + ufwBlock,
		"no header":                "<4>kernel: " + ufwBlock,
		"pfSense":                  "<134>Jan  1 03:00:00 filterlog[4242]: " + pfBlock,
		"pfSense with its name":    "<134>Jan  1 03:00:00 pfsense.home.arpa filterlog[4242]: " + pfBlock,
		"OPNsense, RFC 5424":       `<134>1 2027-01-01T03:00:00+01:00 OPNsense.localdomain filterlog 4242 - [meta sequenceId="17"] ` + pfBlock,
		"OPNsense, no structured":  "<134>1 2027-01-01T03:00:00+01:00 OPNsense.localdomain filterlog 4242 - - " + pfBlock,
		"OPNsense, RFC 3164":       "<134>Jan  1 03:00:00 OPNsense.localdomain filterlog[4242]: " + pfBlock,
		"named after its own rule": "<4>Jan  1 03:00:00 router DROP: " + strings.TrimPrefix(ufwBlock, "[12345.678901] [UFW BLOCK] "),
	} {
		e := syslogEvent(line)
		if e.Type != "network_connection" || e.SourceIP != "203.0.113.77" || e.DestIP != "198.51.100.20" ||
			e.Details["dest_port"] != "23" || e.Details["src_port"] != "51544" || e.Details["protocol"] != "tcp" ||
			e.Details["action"] != "block" || e.Details["tcp_flags"] != "SYN" || e.Severity != core.SeverityLow {
			t.Errorf("%s: %s %s > %s %v", name, e.Type, e.SourceIP, e.DestIP, e.Details)
		}
		if e.Details["syslog_transport_ip"] != relay || core.EventMayAffectLocalResponse(e) {
			t.Errorf("%s: the sender is lost, or the event may block: %v", name, e.Details)
		}
	}
}

// Nobody is named when the line of a firewall cannot be read, above all not the
// firewall itself.
func TestDamagedFirewallSyslogNamesNobody(t *testing.T) {
	for _, line := range []string{
		"<134>Jan  1 03:00:00 filterlog[4242]: 5,,,1000000103,igb0,match,block,in,4,0x0",
		"<134>1 2027-01-01T03:00:00+01:00 fw filterlog 4242 - - " + strings.Replace(pfBlock, "203.0.113.77", "nobody", 1),
		"<4>Jan  1 03:00:00 web1 kernel: " + strings.Replace(ufwBlock, "DST=", "SRC=10.0.0.1 DST=", 1),
		"<4>1 2027-01-01T03:00:00Z web1 kernel - - - " + strings.Replace(ufwBlock, "DPT=23", "DPT=99999", 1),
	} {
		if e := syslogEvent(line); e.SourceIP != "" || e.DestIP != "" || e.Type != "syslog_event" {
			t.Errorf("%s %q %q from %.90s", e.Type, e.SourceIP, e.DestIP, line)
		}
	}
}

// Text that a stranger typed at a sign-in or into a web address is no packet.
func TestTypedTextIsNoFirewallLine(t *testing.T) {
	for _, line := range []string{
		"<38>Jan  1 03:00:00 web1 sshd[1]: Invalid user " + ufwBlock + "from 198.51.100.9 port 4000",
		"<38>Jan  1 03:00:00 web1 sshd[1]: Invalid user filterlog[1]: " + pfBlock + " from 198.51.100.9 port 4000",
		"<38>1 2027-01-01T03:00:00Z web1 sshd 1 - - Invalid user kernel: " + ufwBlock + "from 198.51.100.9 port 4000",
	} {
		if e := syslogEvent(line); e.Details["firewall"] != nil || e.SourceIP == "203.0.113.77" {
			t.Errorf("%s %q %v", e.Type, e.SourceIP, e.Details)
		}
	}
}

func TestSyslogPortsByName(t *testing.T) {
	for line, want := range map[string][2]any{
		"<13>Jan  1 03:00:00 fw acme: connection denied src=192.0.2.5 sport=40000 dst=10.0.0.1 dport=22":               {"40000", "22"},
		"<13>Jan  1 03:00:00 fw acme: connection denied dst=10.0.0.1 dst_port: 22 src=192.0.2.5 src_port: 40000":       {"40000", "22"},
		"<38>Jan  1 03:00:00 web1 sshd[1]: Failed password for invalid user port 99 from 198.51.100.9 port 40000 ssh2": {"40000", nil},
		"<13>Jan  1 03:00:00 web1 acme: connection refused on port 8443":                                               {nil, "8443"},
	} {
		if e := syslogEvent(line); e.Details["src_port"] != want[0] || e.Details["dest_port"] != want[1] {
			t.Errorf("source %v, destination %v: %s", e.Details["src_port"], e.Details["dest_port"], line)
		}
	}
}
