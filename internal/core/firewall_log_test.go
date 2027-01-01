package core

import (
	"strings"
	"testing"
)

const (
	ufwLine     = `[UFW BLOCK] IN=eth0 OUT= MAC=02:42:ac:11:00:02:02:42:0a:00:00:01:08:00 SRC=203.0.113.77 DST=198.51.100.20 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=54321 DF PROTO=TCP SPT=51544 DPT=23 WINDOW=64240 RES=0x00 SYN URGP=0 `
	pfSenseLine = `5,,,1000000103,igb0,match,block,in,4,0x0,,52,54321,0,DF,6,tcp,60,203.0.113.77,198.51.100.20,51544,23,0,S,3210987654,,64240,,mss;sackOK;TS`
)

func TestFirewallLinesInEachForm(t *testing.T) {
	for name, c := range map[string]struct {
		line string
		want FirewallRecord
	}{
		"UFW in kern.log": {"Jan  1 03:00:00 web1 kernel: [12345.678901] " + ufwLine,
			FirewallRecord{"netfilter", "block", "203.0.113.77", "198.51.100.20", "tcp", 51544, 23, "SYN", "in", "eth0"}},
		"UFW with a newer time": {"2027-01-01T03:00:00.123456+00:00 web1 kernel: " + ufwLine,
			FirewallRecord{"netfilter", "block", "203.0.113.77", "198.51.100.20", "tcp", 51544, 23, "SYN", "in", "eth0"}},
		"UFW lets through": {"Jan  1 03:00:00 web1 kernel: " + strings.Replace(ufwLine, "UFW BLOCK", "UFW ALLOW", 1),
			FirewallRecord{"netfilter", "pass", "203.0.113.77", "198.51.100.20", "tcp", 51544, 23, "SYN", "in", "eth0"}},
		"UFW only watches": {"Jan  1 03:00:00 web1 kernel: " + strings.Replace(ufwLine, "UFW BLOCK", "UFW AUDIT", 1),
			FirewallRecord{"netfilter", "", "203.0.113.77", "198.51.100.20", "tcp", 51544, 23, "SYN", "in", "eth0"}},
		"firewalld rejects": {"Jan  1 03:00:00 fw kernel: FINAL_REJECT: IN=ens3 OUT= MAC= SRC=10.0.0.9 DST=10.0.0.1 LEN=29 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=UDP SPT=40000 DPT=161 LEN=9 ",
			FirewallRecord{"netfilter", "reject", "10.0.0.9", "10.0.0.1", "udp", 40000, 161, "", "in", "ens3"}},
		"prefix without a space": {"Jan  1 03:00:00 fw kernel: DROPIN=eth0 OUT=eth1 SRC=10.0.0.9 DST=10.1.0.1 LEN=60 TTL=64 ID=1 PROTO=TCP SPT=40000 DPT=445 WINDOW=1024 RES=0x00 SYN URGP=0",
			FirewallRecord{"netfilter", "block", "10.0.0.9", "10.1.0.1", "tcp", 40000, 445, "SYN", "forward", "eth0"}},
		"ulogd, no program name": {"Jan  1 03:00:00 fw DROP-IN IN=eth0 OUT= MAC= SRC=10.0.0.9 DST=10.0.0.1 LEN=40 TTL=64 ID=1 PROTO=TCP SPT=40000 DPT=22 SEQ=1 ACK=0 WINDOW=1024 RES=0 FIN URG PSH URGP=0",
			FirewallRecord{"netfilter", "block", "10.0.0.9", "10.0.0.1", "tcp", 40000, 22, "FIN,URG,PSH", "in", "eth0"}},
		"no flags at all": {"Jan  1 03:00:00 fw kernel: DROP IN=eth0 OUT= MAC= SRC=10.0.0.9 DST=10.0.0.1 LEN=40 TTL=64 ID=1 PROTO=TCP SPT=40000 DPT=22 WINDOW=1024 RES=0x00 URGP=0",
			FirewallRecord{"netfilter", "block", "10.0.0.9", "10.0.0.1", "tcp", 40000, 22, "NONE", "in", "eth0"}},
		"IPv6": {"Jan  1 03:00:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=33:33 SRC=2001:0db8:0000:0000:0000:0000:0000:0005 DST=2001:0db8:0000:0000:0000:0000:0000:0001 LEN=80 TC=0 HOPLIMIT=60 FLOWLBL=7 PROTO=TCP SPT=40000 DPT=22 WINDOW=64800 RES=0x00 SYN URGP=0",
			FirewallRecord{"netfilter", "block", "2001:db8::5", "2001:db8::1", "tcp", 40000, 22, "SYN", "in", "eth0"}},
		"an ICMP error carries another packet": {"Jan  1 03:00:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=02:42 SRC=10.0.0.9 DST=10.0.0.1 LEN=88 TOS=0x00 PREC=0x00 TTL=64 ID=7 PROTO=ICMP TYPE=3 CODE=3 [SRC=10.0.0.1 DST=10.0.0.9 LEN=60 TTL=64 ID=8 PROTO=UDP SPT=5 DPT=6 LEN=40 ]",
			FirewallRecord{"netfilter", "block", "10.0.0.9", "10.0.0.1", "icmp", 0, 0, "", "in", "eth0"}},
		"a ping has two IDs": {"Jan  1 03:00:00 fw kernel: [UFW BLOCK] IN= OUT=eth0 SRC=10.0.0.9 DST=10.0.0.1 LEN=84 TTL=64 ID=7 DF PROTO=ICMP TYPE=8 CODE=0 ID=12 SEQ=1",
			FirewallRecord{"netfilter", "block", "10.0.0.9", "10.0.0.1", "icmp", 0, 0, "", "out", "eth0"}},
		"pfSense": {"Jan  1 03:00:00 pfsense filterlog[4242]: " + pfSenseLine,
			FirewallRecord{"filterlog", "block", "203.0.113.77", "198.51.100.20", "tcp", 51544, 23, "SYN", "in", "igb0"}},
		"pfSense without a computer name": {"Jan  1 03:00:00 filterlog[4242]: " + pfSenseLine,
			FirewallRecord{"filterlog", "block", "203.0.113.77", "198.51.100.20", "tcp", 51544, 23, "SYN", "in", "igb0"}},
		"OPNsense file": {`<134>1 2027-01-01T03:00:00+01:00 OPNsense.localdomain filterlog 4242 - [meta sequenceId="17"] 11,,,fae559338f65e11c53669fc3642c93c2,vtnet1,match,pass,out,4,0x0,,127,1402,0,DF,6,tcp,52,192.168.1.10,192.0.2.80,50133,443,0,S,1846286473,,64240,,mss;nop;wscale;nop;nop;sackOK`,
			FirewallRecord{"filterlog", "pass", "192.168.1.10", "192.0.2.80", "tcp", 50133, 443, "SYN", "out", "vtnet1"}},
		"values alone, late answer": {"7,,,0,igb0,state-mismatch,block,in,4,0x0,,52,1,0,DF,6,tcp,40,192.0.2.80,198.51.100.20,443,50133,0,FA,1,2,64240,,",
			FirewallRecord{"filterlog", "block", "192.0.2.80", "198.51.100.20", "tcp", 443, 50133, "FIN,ACK", "in", "igb0"}},
	} {
		got, ok, seen := ReadFirewallLine(c.line)
		if !ok || !seen || got != c.want {
			t.Errorf("%s:\n got %+v ok=%t seen=%t\nwant %+v", name, got, ok, seen, c.want)
		}
	}
}

// A name typed at a sign-in, a web address or a message of any program can look
// like a firewall line. Only the program in front of the line counts.
func TestOtherProgramsCannotWriteFirewallRecords(t *testing.T) {
	packet := strings.TrimPrefix(ufwLine, "[UFW BLOCK] ")
	for _, line := range []string{
		"Jan  1 03:00:00 web1 sshd[1]: Invalid user " + ufwLine + " from 192.0.2.1 port 4000",
		"Jan  1 03:00:00 web1 sshd[1]: Invalid user x kernel: " + ufwLine,
		"Jan  1 03:00:00 web1 sshd[1]: Invalid user filterlog[1]: " + pfSenseLine,
		"Jan  1 03:00:00 web1 sshd: " + pfSenseLine,
		"Jan  1 03:00:00 web1 app: blocked " + packet,
		"Jan  1 03:00:00 web1 app[7]: DROP " + packet,
		`192.0.2.1 - - [01/Jan/2027:03:00:00 +0000] "GET /?` + ufwLine + ` HTTP/1.1" 404 1`,
		`192.0.2.1 - - [01/Jan/2027:03:00:00 +0000] "GET /?a kernel: ` + ufwLine + ` HTTP/1.1" 404 1`,
	} {
		if r, ok, _ := ReadFirewallLine(line); ok {
			t.Errorf("accepted %q as %+v", line, r)
		}
	}
	for _, program := range []string{"sshd", "nginx", "app", "postfix/smtpd", "CRON"} {
		if _, ok := ReadFirewallLog(program, ufwLine); ok {
			t.Error("accepted from", program)
		}
	}
}

func TestDamagedFirewallLines(t *testing.T) {
	kernel := "Jan  1 03:00:00 web1 kernel: "
	for name, line := range map[string]string{
		"no source":           strings.Replace(ufwLine, "SRC=203.0.113.77 ", "", 1),
		"source is a name":    strings.Replace(ufwLine, "203.0.113.77", "evil.example", 1),
		"source twice":        strings.Replace(ufwLine, "DST=", "SRC=10.0.0.1 DST=", 1),
		"port too large":      strings.Replace(ufwLine, "DPT=23", "DPT=70000", 1),
		"port negative":       strings.Replace(ufwLine, "DPT=23", "DPT=-1", 1),
		"families mixed":      strings.Replace(ufwLine, "198.51.100.20", "2001:db8::1", 1),
		"cut in the middle":   ufwLine[:120],
		"protocol with quote": strings.Replace(ufwLine, "PROTO=TCP", `PROTO="<b>`, 1),
	} {
		if r, ok, seen := ReadFirewallLine(kernel + line); ok || !seen {
			t.Errorf("%s: ok=%t seen=%t %+v", name, ok, seen, r)
		}
	}
	for cut := range strings.Count(pfSenseLine, ",") {
		fields := strings.Split(pfSenseLine, ",")[:cut+1]
		if _, ok := ReadFirewallLog("filterlog", strings.Join(fields, ",")); ok && cut < 21 {
			t.Errorf("accepted %d of the fields", cut+1)
		}
	}
	for _, line := range []string{"", "\x00", kernel + "usb 1-1: new device", kernel + strings.Repeat("IN=a OUT=b ", 4000), strings.Repeat(",", 5000)} {
		if _, ok, _ := ReadFirewallLine(line); ok {
			t.Errorf("accepted %.40q", line)
		}
	}
}

func TestFirewallRecordIsOnlyAnObservation(t *testing.T) {
	r, _, _ := ReadFirewallLine("Jan  1 03:00:00 web1 kernel: " + ufwLine)
	event := NewSecurityEvent("x", "syslog_event", SeverityCritical, "")
	r.Fill(event)
	if EventMayAffectLocalResponse(event) || event.Severity != SeverityLow || event.Details["dest_port"] != "23" || event.Details["src_port"] != "51544" {
		t.Errorf("%+v", event)
	}
	if s := r.Summary(); s != "block tcp 203.0.113.77 → 198.51.100.20:23" {
		t.Error(s)
	}
}

func FuzzReadFirewallLine(f *testing.F) {
	f.Add("Jan  1 03:00:00 web1 kernel: " + ufwLine)
	f.Add("Jan  1 03:00:00 fw filterlog[1]: " + pfSenseLine)
	f.Fuzz(func(t *testing.T, line string) {
		if r, ok, _ := ReadFirewallLine(line); ok {
			if validateIPAddressText(r.SourceIP) || validateIPAddressText(r.DestIP) || r.DestPort > 65535 {
				t.Errorf("%+v", r)
			}
			_ = r.Summary()
		}
	})
}

func validateIPAddressText(ip string) bool { return ip == "" || strings.ContainsAny(ip, " \t%\"'<>") }
