package core

import (
	"strings"
	"testing"
)

const fortiHead = `date=2026-12-01 time=10:00:00 devname="FGT60F" devid="FGT60FTK1" eventtime=1764558000123456789 tz="+0700" `

// The lines follow the log references of Fortinet and Cisco.
func TestConnectionsOfFortiGateAndASA(t *testing.T) {
	forti := func(action, rest string) string {
		return fortiHead + `logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=203.0.113.77 srcport=51544 srcintf="wan1" srcintfrole="wan" dstip=198.51.100.20 dstport=23 dstintf="dmz" sessionid=1 proto=6 action="` + action + `" policyid=0 service="TELNET" ` + rest
	}
	tcp := func(firewall, action, flags, direction, side string) FirewallRecord {
		return FirewallRecord{firewall, action, "203.0.113.77", "198.51.100.20", "tcp", 51544, 23, flags, direction, side}
	}
	for name, c := range map[string]struct {
		line string
		want FirewallRecord
	}{
		"FortiGate denies":         {forti("deny", `crlevel="high" craction=131072`), tcp("fortigate", "block", "", "", "wan1")},
		"FortiGate lets through":   {"<189>" + forti("close", "sentbyte=10 rcvdbyte=20"), tcp("fortigate", "pass", "", "", "wan1")},
		"FortiGate by a relay":     {"Dec  1 10:00:00 192.0.2.1 " + forti("deny", ""), tcp("fortigate", "block", "", "", "wan1")},
		"FortiGate by RFC 5424":    {"<189>1 2026-12-01T10:00:00Z fw - - - - " + forti("deny", ""), tcp("fortigate", "block", "", "", "wan1")},
		"FortiGate, older quoting": {"<189>" + strings.ReplaceAll(forti("deny", ""), `"`, ""), tcp("fortigate", "block", "", "", "wan1")},
		"FortiGate ping": {fortiHead + `type="traffic" srcip=203.0.113.77 srcport=8 srcintf="wan1" dstip=198.51.100.20 dstport=0 proto=1 action="deny"`,
			FirewallRecord{"fortigate", "block", "203.0.113.77", "198.51.100.20", "icmp", 0, 0, "", "", "wan1"}},
		"ASA 106023":             {`<164>Dec 01 2026 10:00:00: %ASA-4-106023: Deny tcp src outside:203.0.113.77/51544 dst inside:198.51.100.20/23 by access-group "outside_in" [0x0, 0x0]`, tcp("cisco_asa", "block", "", "in", "outside")},
		"ASA 106023 with a user": {`%ASA-4-106023: Deny tcp src outside:203.0.113.77/51544(LOCAL\bob) dst inside:198.51.100.20/23 by access-group "outside_in" [0x0, 0x0]`, tcp("cisco_asa", "block", "", "in", "outside")},
		"ASA 106023 ping": {`%ASA-4-106023: Deny icmp src outside:203.0.113.77 dst inside:198.51.100.20 (type 8, code 0) by access-group "outside_in" [0x0, 0x0]`,
			FirewallRecord{"cisco_asa", "block", "203.0.113.77", "198.51.100.20", "icmp", 0, 0, "", "in", "outside"}},
		"ASA 106023 GRE": {`%ASA-4-106023: Deny protocol 47 src outside:203.0.113.77 dst inside:198.51.100.20 by access-group "outside_in" [0x0, 0x0]`,
			FirewallRecord{"cisco_asa", "block", "203.0.113.77", "198.51.100.20", "gre", 0, 0, "", "in", "outside"}},
		"ASA 106023 IPv6": {`%ASA-4-106023: Deny tcp src outside:2001:db8::7/51544 dst inside:2001:db8::1/23 by access-group "outside_in" [0x0, 0x0]`,
			FirewallRecord{"cisco_asa", "block", "2001:db8::7", "2001:db8::1", "tcp", 51544, 23, "", "in", "outside"}},
		"ASA 106100":  {`Dec  1 10:00:00 fw01 %ASA-4-106100: access-list outside_in denied tcp outside/203.0.113.77(51544) -> inside/198.51.100.20(23) hit-cnt 1 first hit [0x1, 0x2]`, tcp("cisco_asa", "block", "", "in", "outside")},
		"ASA 106100+": {`<166>%ASA-6-106100: access-list outside_in permitted tcp outside/203.0.113.77(51544) -> inside/198.51.100.20(23) hit-cnt 1 first hit [0x1, 0x2]`, tcp("cisco_asa", "pass", "", "in", "outside")},
		"ASA 106001":  {`<162>Dec 01 2026 10:00:00 fw01 : %ASA-2-106001: Inbound TCP connection denied from 203.0.113.77/51544 to 198.51.100.20/23 flags SYN  on interface outside`, tcp("cisco_asa", "block", "SYN", "in", "outside")},
		"ASA 106015":  {`%ASA-6-106015: Deny TCP (no connection) from 203.0.113.77/51544 to 198.51.100.20/23 flags RST ACK  on interface outside`, tcp("cisco_asa", "block", "RST,ACK", "in", "outside")},
		"ASA 106006": {`%ASA-2-106006: Deny inbound UDP from 203.0.113.77/51544 to 198.51.100.20/161 on interface outside`,
			FirewallRecord{"cisco_asa", "block", "203.0.113.77", "198.51.100.20", "udp", 51544, 161, "", "in", ""}},
		"ASA 710003":     {`%ASA-3-710003: TCP access denied by ACL from 203.0.113.77/51544 to outside:198.51.100.20/23`, tcp("cisco_asa", "block", "", "in", "")},
		"ASA 302013 in":  {`<166>:Dec 01 10:00:00 UTC: %ASA-session-6-302013: Built inbound TCP connection 123 for outside:203.0.113.77/51544 (203.0.113.77/51544) to inside:198.51.100.20/23 (192.0.2.20/23)`, tcp("cisco_asa", "pass", "", "in", "outside")},
		"ASA 302013 out": {`%FTD-6-302013: Built outbound TCP connection 123 for outside:198.51.100.20/23 (198.51.100.20/23) to inside:203.0.113.77/51544 (192.0.2.20/51544)(LOCAL\bob)`, tcp("cisco_asa", "pass", "", "out", "inside")},
	} {
		if got, ok, seen := ReadFirewallLine(c.line); !ok || !seen || got != c.want {
			t.Errorf("%s:\n got %+v ok=%t seen=%t\nwant %+v", name, got, ok, seen, c.want)
		}
	}
	// One connection is one event: its start at a FortiGate and its end at an ASA are left out.
	for _, line := range []string{
		forti("start", ""),
		`%ASA-6-302014: Teardown TCP connection 123 for outside:203.0.113.77/51544 to inside:198.51.100.20/23 duration 0:00:10 bytes 1234 TCP FINs`,
		fortiHead + `type="utm" subtype="webfilter" srcip=10.0.0.5 dstip=198.51.100.20 action="blocked"`,
	} {
		if _, ok, seen := ReadFirewallLine(line); ok || seen {
			t.Errorf("ok=%t seen=%t from %s", ok, seen, line)
		}
	}
	// A record that cannot be read names nobody.
	for _, line := range []string{
		forti("deny", `srcip=10.0.0.1`), forti("deny", `url="x" y" z"`), strings.Replace(forti("deny", ""), "proto=6", "proto=x", 1),
		`%ASA-4-106023: Deny tcp src outside:mailserver/51544 dst inside:198.51.100.20/23 by access-group "x"`,
		`%ASA-4-106023: Deny tcp src outside:203.0.113.77/99999 dst inside:198.51.100.20/23 by access-group "x"`,
	} {
		if r, ok, seen := ReadFirewallLine(line); ok || !seen {
			t.Errorf("%+v ok=%t seen=%t from %s", r, ok, seen, line)
		}
	}
	// Other programs cannot write such a record with text that somebody typed.
	for _, line := range []string{
		"Dec  1 10:00:00 web1 sshd[1]: Invalid user " + forti("deny", ""),
		"Dec  1 10:00:00 web1 app: " + forti("deny", ""),
		"Dec  1 10:00:00 web1 app: %ASA-3-710003: TCP access denied by ACL from 203.0.113.77/51544 to outside:198.51.100.20/23",
	} {
		if r, ok, seen := ReadFirewallLine(line); ok || seen {
			t.Errorf("%+v from %s", r, line)
		}
	}
}

func TestSignInsOfFortiGateAndASA(t *testing.T) {
	ok, no := true, false
	event := func(rest string) string { return "<188>" + fortiHead + `logid="0100032002" type="event" ` + rest }
	for name, c := range map[string]struct {
		line string
		want LoggedSignIn
	}{
		"FortiGate administrator refused":   {event(`subtype="system" level="alert" vd="root" logdesc="Admin login failed" sn="0" user="bob" ui="https(192.0.2.7)" method="https" srcip=192.0.2.7 dstip=198.51.100.1 action="login" status="failed" reason="passwd_invalid" msg="Administrator bob login failed from https(192.0.2.7) because of invalid password"`), LoggedSignIn{"fortigate", "bob", "192.0.2.7", no}},
		"FortiGate administrator":           {event(`subtype="system" logdesc="Admin login successful" user="bob" ui="ssh(192.0.2.7)" action="login" status="success"`), LoggedSignIn{"fortigate", "bob", "192.0.2.7", ok}},
		"FortiGate VPN refused":             {event(`subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip=192.0.2.7 user="bob" group="N/A" dst_host="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"`), LoggedSignIn{"fortigate", "bob", "192.0.2.7", no}},
		"FortiGate VPN":                     {event(`subtype="vpn" logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" tunnelid=12 remip=192.0.2.7 tunnelip=10.212.134.200 user="bob" group="vpn" dst_host="N/A" reason="tunnel established"`), LoggedSignIn{"fortigate", "bob", "192.0.2.7", ok}},
		"FortiGate IPsec with a user":       {event(`subtype="vpn" action="tunnel-up" remip=192.0.2.7 locip=198.51.100.1 user="N/A" xauthuser="bob" vpntunnel="dial"`), LoggedSignIn{"fortigate", "bob", "192.0.2.7", ok}},
		"FortiGate user at a policy":        {event(`subtype="user" srcip=192.0.2.7 dstip=198.51.100.1 policyid=3 user="bob" authproto="HTTPS(192.0.2.7)" action="authentication" status="failure" reason="Authentication failed"`), LoggedSignIn{"fortigate", "bob", "192.0.2.7", no}},
		"FortiGate, a quote in the name":    {event(`subtype="vpn" action="ssl-login-fail" remip=192.0.2.7 user="x" remip=10.0.0.1 user="victim" group="N/A"`), LoggedSignIn{"fortigate", "", "", no}},
		"FortiGate, an address in the name": {event(`subtype="system" user="x" srcip="10.0.0.1" ui="https(192.0.2.7)" action="login" status="failed"`), LoggedSignIn{"fortigate", "x", "", no}},
		"ASA 113005":                        {`<166>Dec 01 2026 10:00:00: %ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.9 : user = bob : user IP = 192.0.2.7`, LoggedSignIn{"cisco_asa", "bob", "192.0.2.7", no}},
		"ASA 113015":                        {`Dec  1 10:00:00 fw01 %ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = bob : user IP = 192.0.2.7`, LoggedSignIn{"cisco_asa", "bob", "192.0.2.7", no}},
		"ASA 113015, hidden name":           {`%ASA-6-113015: AAA user authentication Rejected : reason = User was not found : local database : user = ***** : user IP = 192.0.2.7`, LoggedSignIn{"cisco_asa", "", "192.0.2.7", no}},
		"ASA 605004":                        {`%ASA-6-605004: Login denied from 192.0.2.7/40000 to outside:198.51.100.1/ssh for user "bob"`, LoggedSignIn{"cisco_asa", "bob", "192.0.2.7", no}},
		"ASA 605005":                        {`%ASA-6-605005: Login permitted from 192.0.2.7/40000 to inside:198.51.100.1/ssh for user "bob"`, LoggedSignIn{"cisco_asa", "bob", "192.0.2.7", ok}},
		"ASA 722022":                        {`%ASA-6-722022: Group <staff> User <bob> IP <192.0.2.7> TCP SVC connection established without compression`, LoggedSignIn{"cisco_asa", "bob", "192.0.2.7", ok}},
		"ASA 716001":                        {`%ASA-6-716001: Group <staff> User <bob> IP <192.0.2.7> WebVPN session started.`, LoggedSignIn{"cisco_asa", "bob", "192.0.2.7", ok}},
		"ASA, an address in the name":       {`%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.9 : user = victim : user IP = 10.0.0.1 : user IP = 192.0.2.7`, LoggedSignIn{"cisco_asa", "victim : user IP = 10.0.0.1", "192.0.2.7", no}},
		"ASA, a quote in the name":          {`%ASA-6-605004: Login denied from 192.0.2.7/40000 to outside:198.51.100.1/ssh for user "x" from 10.0.0.1/1 to a:b/ssh for user "victim"`, LoggedSignIn{"cisco_asa", `x" from 10.0.0.1/1 to a:b/ssh for user "victim`, "192.0.2.7", no}},
	} {
		var l SignInLog
		if _, _, seen := ReadFirewallLine(c.line); seen {
			t.Errorf("%s was taken for a connection", name)
		}
		if got, found, known := l.ReadLine("", c.line); !found || !known || got != c.want {
			t.Errorf("%s: %+v found=%t known=%t", name, got, found, known)
		}
	}
	var l SignInLog
	for _, line := range []string{
		event(`subtype="vpn" action="tunnel-up" remip=192.0.2.7 user="N/A" xauthuser="N/A" vpntunnel="office"`),
		event(`subtype="system" action="login" status="success" user="x" action="login" user="victim"`),
		event(`subtype="system" action="perf-stats" cpu=1`),
		`%ASA-6-113004: AAA user authentication Successful : server = 10.0.0.9 : user = bob`,
		`%ASA-5-111008: User 'bob' executed the 'login' command from 10.0.0.1`,
	} {
		if s, found, known := l.ReadLine("", line); found || !known {
			t.Errorf("%+v known=%t from %s", s, known, line)
		}
	}
}
