package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	sumA = "cf23df2207d99a74fbe169e3eba035e633b65d94"
	ja3A = "e7d705a3286e19ea42f587b344ee6865"
	ja4A = "t13d1516h2_8daaf6152771_b186095e22b6"
)

func suricataEvents(t *testing.T, line string) ([]*core.SecurityEvent, bool) {
	t.Helper()
	return NewSuricataCollector("eve.json", "").read(line, zerolog.Nop())
}

// shape is what the checks read of an event.
func shape(events []*core.SecurityEvent) (out []string) {
	for _, e := range events {
		line := fmt.Sprintf("%s %s %s>%s", e.Type, e.Severity, e.SourceIP, e.DestIP)
		for _, key := range []string{"rule", "rule_id", "vendor_level", "action", "state", "bytes_out", "bytes_in", "duration_ms", "domain", "query_type", "response_code", "response_size", "server_name", "tls_version",
			"cipher_suite", "ja3", "ja4", "fingerprint", "issuer", "self_signed", "days_until_expiry", "key_algorithm", "dest_host", "ticket_type", "username", "service_name", "encryption_type", "auth_protocol", "method", "share", "filename", "hash", "signed_in", "techniques"} {
			if v, ok := e.Details[key]; ok {
				line += fmt.Sprintf(" %s=%v", key, v)
			}
		}
		out = append(out, line)
	}
	return out
}

func wantShape(t *testing.T, name string, events []*core.SecurityEvent, want ...string) {
	t.Helper()
	got := shape(events)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n got %s\nwant %s", name, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
	for _, e := range events {
		if !e.ObservationOnly || core.EventMayAffectLocalResponse(e) || !strings.HasPrefix(e.Source, "collector:") {
			t.Errorf("%s: %s may lead to a block", name, e.Type)
		}
	}
}

func TestSuricataRecords(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	head := `{"timestamp":"` + now.Format("2006-01-02T15:04:05.000000-0700") + `","flow_id":1805461738637437,"in_iface":"eth0","event_type":"%s","src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":%d,"proto":"%s",`
	line := func(kind, src string, sport int, dst string, dport int, proto, rest string) string {
		return fmt.Sprintf(head, kind, src, sport, dst, dport, proto) + rest + "}"
	}
	flow := func(sent, received int, state, flags string) string {
		tcp := ""
		if flags != "" {
			tcp = `,"tcp":{"tcp_flags":"1b","tcp_flags_ts":"02","tcp_flags_tc":"` + flags + `","syn":true,"state":"` + state + `"}`
		}
		return fmt.Sprintf(`"app_proto":"tls","flow":{"pkts_toserver":10,"pkts_toclient":8,"bytes_toserver":%d,"bytes_toclient":%d,"start":"%s","end":"%s","age":3,"state":"%s","reason":"timeout","alerted":false}%s`,
			sent, received, now.Add(-5*time.Second).Format("2006-01-02T15:04:05.000000-0700"), now.Add(-2*time.Second).Format("2006-01-02T15:04:05.000000-0700"), state, tcp)
	}
	for name, c := range map[string]struct {
		line string
		want []string
	}{
		"alert": {line("alert", "203.0.113.9", 51000, "10.0.0.5", 80, "TCP", `"alert":{"action":"allowed","gid":1,"signature_id":2024897,"rev":1,"signature":"ET HUNTING Example","category":"A Network Trojan was detected","severity":1,"metadata":{"signature_severity":["Major"],"mitre_technique_id":["T1190"]}},"http":{"hostname":"www.example.com","url":"/?token=secret"}`),
			[]string{"external_finding HIGH 203.0.113.9>10.0.0.5 rule=ET HUNTING Example rule_id=1:2024897 vendor_level=1 action=allowed dest_host=www.example.com techniques=T1190"}},
		"alert, blocked": {line("alert", "203.0.113.9", 51000, "10.0.0.5", 80, "TCP", `"alert":{"action":"blocked","gid":1,"signature_id":1,"signature":"X","category":"","severity":1}`),
			[]string{"external_finding MEDIUM 203.0.113.9>10.0.0.5 rule=X rule_id=1:1 vendor_level=1 action=blocked"}},
		"alert about a house rule": {line("alert", "10.0.0.5", 51000, "203.0.113.9", 443, "TCP", `"alert":{"action":"allowed","gid":1,"signature_id":1,"signature":"ET POLICY X","category":"Potential Corporate Privacy Violation","severity":1}`),
			[]string{"external_finding MEDIUM 10.0.0.5>203.0.113.9 rule=ET POLICY X rule_id=1:1 vendor_level=1 action=allowed"}},
		"alert, only information": {line("alert", "10.0.0.5", 51000, "203.0.113.9", 443, "TCP", `"alert":{"action":"allowed","gid":1,"signature_id":1,"signature":"ET INFO X","category":"Misc activity","severity":3}`),
			[]string{"external_finding LOW 10.0.0.5>203.0.113.9 rule=ET INFO X rule_id=1:1 vendor_level=3 action=allowed"}},
		"connection": {line("flow", "10.0.0.5", 51000, "203.0.113.9", 443, "TCP", flow(2400, 91000, "closed", "1b")),
			[]string{"network_connection INFO 10.0.0.5>203.0.113.9 state=closed bytes_out=2400 bytes_in=91000 duration_ms=3000"}},
		"refused connection": {line("flow", "10.0.0.5", 51000, "10.0.0.9", 23, "TCP", flow(74, 60, "closed", "14")),
			[]string{"network_connection INFO 10.0.0.5>10.0.0.9 state=REJ bytes_out=74 bytes_in=0 duration_ms=3000"}},
		"connection without an answer": {line("flow", "10.0.0.5", 51000, "10.0.0.9", 23, "TCP", flow(74, 0, "new", "00")),
			[]string{"network_connection INFO 10.0.0.5>10.0.0.9 state=S0 bytes_out=74 bytes_in=0 duration_ms=3000"}},
		"question, version 3": {line("dns", "10.0.0.5", 51000, "10.0.0.53", 53, "UDP", `"dns":{"version":3,"type":"request","id":1,"queries":[{"rrname":"Twitter.com","rrtype":"A"}]}`),
			[]string{"dns_query INFO 10.0.0.5>10.0.0.53 domain=twitter.com query_type=A"}},
		"question, version 2": {line("dns", "10.0.0.5", 51000, "10.0.0.53", 53, "UDP", `"dns":{"type":"query","id":1,"rrname":"twitter.com","rrtype":"TXT","tx_id":0}`),
			[]string{"dns_query INFO 10.0.0.5>10.0.0.53 domain=twitter.com query_type=TXT"}},
		"unknown name": {line("dns", "10.0.0.53", 53, "10.0.0.5", 51000, "UDP", `"dns":{"version":2,"type":"answer","id":1,"flags":"8183","rrname":"abc.example","rrtype":"A","rcode":"NXDOMAIN"}`),
			[]string{"dns_response INFO 10.0.0.5>10.0.0.53 domain=abc.example query_type=A response_code=NXDOMAIN"}},
		"answer": {line("dns", "10.0.0.5", 51000, "10.0.0.53", 53, "UDP", `"dns":{"version":3,"type":"answer","rcode":"NOERROR","queries":[{"rrname":"a.example","rrtype":"A"}],"answers":[{"rrname":"a.example","rrtype":"A","ttl":1,"rdata":"192.0.2.1"}]}`), nil},
		"TLS outside": {line("tls", "10.0.0.5", 51000, "203.0.113.9", 443, "TCP", `"tls":{"subject":"CN=*.google.com","issuerdn":"C=US, CN=GIA G2","serial":"0C:00","fingerprint":"cf:23:df:22:07:d9:9a:74:fb:e1:69:e3:eb:a0:35:e6:33:b6:5d:94","sni":"calendar.google.com","version":"TLS 1.2","notbefore":"2017-01-04T10:48:43","notafter":"2017-03-29T10:18:00","ja3":{"hash":"`+ja3A+`","string":"771"},"ja4":"`+ja4A+`"}`),
			[]string{"tls_handshake INFO 10.0.0.5>203.0.113.9 server_name=calendar.google.com tls_version=TLS 1.2 ja3=" + ja3A + " ja4=" + ja4A + " fingerprint=" + sumA,
				"network_request INFO 10.0.0.5>203.0.113.9 dest_host=calendar.google.com",
				"certificate_event INFO 10.0.0.5>203.0.113.9 domain=*.google.com server_name=calendar.google.com fingerprint=" + sumA + " issuer=C=US, CN=GIA G2 self_signed=false"}},
		"TLS inside": {line("tls", "10.0.0.5", 51000, "10.0.0.9", 443, "TCP", `"tls":{"subject":"CN=nas","issuerdn":"CN=nas","fingerprint":"","notafter":"`+now.Add(72*time.Hour+time.Minute).Format("2006-01-02T15:04:05")+`"}`),
			[]string{"tls_handshake INFO 10.0.0.5>10.0.0.9", "certificate_event INFO 10.0.0.5>10.0.0.9 domain=nas issuer=CN=nas self_signed=true days_until_expiry=3"}},
		"TLS again with the same session": {line("tls", "10.0.0.5", 51000, "203.0.113.9", 443, "TCP", `"tls":{"session_resumed":true,"version":"UNDETERMINED"}`),
			[]string{"tls_handshake INFO 10.0.0.5>203.0.113.9"}},
		"web page": {line("http", "10.0.0.5", 51000, "203.0.113.9", 80, "TCP", `"http":{"hostname":"example.com:80","url":"/login?password=x","http_method":"GET"}`),
			[]string{"network_request INFO 10.0.0.5>203.0.113.9 dest_host=example.com"}},
		"service ticket": {line("krb5", "10.0.0.5", 51000, "10.0.0.1", 88, "TCP", `"krb5":{"msg_type":"KRB_TGS_REP","cname":"robin","realm":"CYLERA.LAB","sname":"ldap/dc01","encryption":"aes256-cts-hmac-sha1-96","weak_encryption":false,"ticket_encryption":"rc4-hmac","ticket_weak_encryption":true}`),
			[]string{"kerberos_event INFO 10.0.0.5>10.0.0.1 ticket_type=TGS username=robin service_name=ldap/dc01 encryption_type=rc4-hmac auth_protocol=kerberos"}},
		"wrong Kerberos password": {line("krb5", "10.0.0.1", 88, "10.0.0.5", 51000, "TCP", `"krb5":{"msg_type":"KRB_ERROR","failed_request":"KRB_AS_REQ","error_code":"KDC_ERR_PREAUTH_FAILED","cname":"robin"}`),
			[]string{"auth_failure LOW 10.0.0.5>10.0.0.1 username=robin method=kerberos"}},
		"usual Kerberos start": {line("krb5", "10.0.0.5", 51000, "10.0.0.1", 88, "TCP", `"krb5":{"msg_type":"KRB_ERROR","failed_request":"KRB_AS_REQ","error_code":"KDC_ERR_PREAUTH_REQUIRED","cname":"robin"}`), nil},
		"NTLM sign-in": {line("smb", "10.0.0.5", 51000, "10.0.0.9", 445, "TCP", `"smb":{"id":3,"dialect":"3.11","command":"SMB2_COMMAND_SESSION_SETUP","status":"STATUS_SUCCESS","ntlmssp":{"domain":"CORP","user":"anna","host":"PC1"}}`),
			[]string{"smb_connection INFO 10.0.0.5>10.0.0.9 username=anna auth_protocol=ntlm"}},
		"wrong NTLM password": {line("smb", "10.0.0.5", 51000, "10.0.0.9", 445, "TCP", `"smb":{"id":3,"command":"SMB2_COMMAND_SESSION_SETUP","status":"STATUS_LOGON_FAILURE","ntlmssp":{"domain":"CORP","user":"anna"}}`),
			[]string{"auth_failure LOW 10.0.0.5>10.0.0.9 username=anna method=ntlm"}},
		"remote desktop": {line("rdp", "10.0.0.5", 51000, "10.0.0.9", 3389, "TCP", `"rdp":{"tx_id":1,"event_type":"initial_response","server_supports":["extended_client_data"],"protocol":"hybrid"}`),
			[]string{"rdp_connection INFO 10.0.0.5>10.0.0.9"}},
		"SSH": {line("ssh", "10.0.0.5", 51000, "10.0.0.9", 22, "TCP", `"ssh":{"client":{"proto_version":"2.0","software_version":"OpenSSH_9.6"},"server":{"proto_version":"2.0","software_version":"OpenSSH_8.9"}}`),
			[]string{"ssh_connection INFO 10.0.0.5>10.0.0.9 auth_protocol=ssh"}},
		"file": {line("fileinfo", "203.0.113.9", 80, "10.0.0.5", 51000, "TCP", `"app_proto":"http","fileinfo":{"filename":"/pkg/setup.exe?key=secret","magic":"PE32","gaps":false,"state":"CLOSED","md5":"d41d8cd98f00b204e9800998ecf8427e","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","stored":false,"size":5,"tx_id":0}`),
			[]string{"network_file INFO 203.0.113.9>10.0.0.5 filename=setup.exe hash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}},
		"file without a checksum": {line("fileinfo", "203.0.113.9", 80, "10.0.0.5", 51000, "TCP", `"fileinfo":{"filename":"/a","state":"CLOSED"}`), nil},
		"statistics":              {`{"timestamp":"2027-01-01T00:00:00.000000+0000","event_type":"stats","stats":{"uptime":8}}`, nil},
	} {
		events, ok := suricataEvents(t, c.line)
		if !ok {
			t.Errorf("%s was not read", name)
		}
		wantShape(t, name, events, c.want...)
		for _, e := range events {
			if !e.Timestamp.Equal(now) || e.Details["reported_by"] != "suricata" {
				t.Errorf("%s: time %s, tool %v", name, e.Timestamp, e.Details["reported_by"])
			}
			if data, _ := json.Marshal(e); strings.Contains(string(data), "secret") || strings.Contains(string(data), "password=") {
				t.Errorf("%s keeps a secret: %s", name, data)
			}
		}
	}
}

func TestZeekRecords(t *testing.T) {
	ts := float64(time.Now().Unix()) - 10
	head := fmt.Sprintf(`{"ts":%f,"uid":"CHhAvVGS1DHFjwGM9","id.orig_h":"10.0.0.5","id.orig_p":51000,`, ts)
	to := func(ip string, port int) string {
		return head + fmt.Sprintf(`"id.resp_h":"%s","id.resp_p":%d,`, ip, port)
	}
	for name, c := range map[string]struct {
		log, line string
		want      []string
	}{
		"connection": {"conn", to("203.0.113.9", 443) + `"proto":"tcp","service":"ssl","duration":3.5,"orig_bytes":2400,"resp_bytes":91000,"conn_state":"SF","local_orig":true,"missed_bytes":0,"history":"ShADadFf","orig_pkts":10,"orig_ip_bytes":2900,"resp_pkts":8,"resp_ip_bytes":91400}`,
			[]string{"network_connection INFO 10.0.0.5>203.0.113.9 state=SF bytes_out=2400 bytes_in=91000 duration_ms=3500"}},
		"refused": {"conn", to("10.0.0.9", 23) + `"proto":"tcp","duration":0.01,"orig_bytes":0,"resp_bytes":0,"conn_state":"REJ","history":"Sr"}`,
			[]string{"network_connection INFO 10.0.0.5>10.0.0.9 state=REJ bytes_out=0 bytes_in=0 duration_ms=10"}},
		"no answer": {"conn", to("10.0.0.9", 23) + `"proto":"tcp","conn_state":"S0","history":"S"}`,
			[]string{"network_connection INFO 10.0.0.5>10.0.0.9 state=S0 bytes_out=0 bytes_in=0"}},
		"sizes unknown": {"conn", to("10.0.0.9", 23) + `"proto":"tcp","conn_state":"OTH","history":"D"}`,
			[]string{"network_connection INFO 10.0.0.5>10.0.0.9 state=OTH"}},
		"ping": {"conn", to("10.0.0.9", 0) + `"proto":"icmp","orig_bytes":56,"resp_bytes":56,"conn_state":"OTH"}`,
			[]string{"network_connection INFO 10.0.0.5>10.0.0.9 state=OTH bytes_out=56 bytes_in=56"}},
		"lookup": {"dns", to("10.0.0.53", 53) + `"proto":"udp","trans_id":1,"rtt":0.02,"query":"Example.com","qclass":1,"qclass_name":"C_INTERNET","qtype":1,"qtype_name":"A","rcode":0,"rcode_name":"NOERROR","AA":false,"answers":["93.184.216.34"],"TTLs":[60.0],"rejected":false}`,
			[]string{"dns_query INFO 10.0.0.5>10.0.0.53 domain=example.com query_type=A response_code=NOERROR response_size=13"}},
		"unknown name": {"dns", to("10.0.0.53", 53) + `"proto":"udp","query":"qzxw.example","qtype_name":"A","rcode":3,"rcode_name":"NXDOMAIN"}`,
			[]string{"dns_query INFO 10.0.0.5>10.0.0.53 domain=qzxw.example query_type=A response_code=NXDOMAIN"}},
		"lookup without an answer": {"dns", to("10.0.0.53", 53) + `"proto":"udp","query":"a.example"}`,
			[]string{"dns_query INFO 10.0.0.5>10.0.0.53 domain=a.example"}},
		"TLS": {"ssl", to("203.0.113.9", 443) + `"version":"TLSv12","cipher":"TLS_RSA_WITH_RC4_128_SHA","server_name":"www.example.com","resumed":false,"established":true,"ja3":"` + ja3A + `","ja4":"` + ja4A + `","cert_chain_fps":["` + sumA + `"]}`,
			[]string{"tls_handshake INFO 10.0.0.5>203.0.113.9 server_name=www.example.com tls_version=TLS 1.2 ja3=" + ja3A + " ja4=" + ja4A + " fingerprint=" + sumA, "network_request INFO 10.0.0.5>203.0.113.9 dest_host=www.example.com"}},
		"TLS inside": {"ssl", to("10.0.0.9", 443) + `"version":"TLSv10","cipher":"TLS_RSA_WITH_RC4_128_SHA"}`,
			[]string{"tls_handshake INFO 10.0.0.5>10.0.0.9 tls_version=TLS 1.0 cipher_suite=TLS_RSA_WITH_RC4_128_SHA"}},
		"service ticket": {"kerberos", to("10.0.0.1", 88) + `"request_type":"TGS","client":"anna/CORP.EXAMPLE","service":"HTTP/web1","success":true,"till":1.8e9,"cipher":"rc4-hmac"}`,
			[]string{"kerberos_event INFO 10.0.0.5>10.0.0.1 ticket_type=TGS username=anna service_name=HTTP/web1 encryption_type=rc4-hmac auth_protocol=kerberos"}},
		"wrong Kerberos password": {"kerberos", to("10.0.0.1", 88) + `"request_type":"AS","client":"anna/CORP.EXAMPLE","service":"krbtgt/CORP.EXAMPLE","success":false,"error_msg":"KDC_ERR_PREAUTH_FAILED"}`,
			[]string{"auth_failure LOW 10.0.0.5>10.0.0.1 username=anna method=kerberos"}},
		"NTLM": {"ntlm", to("10.0.0.9", 445) + `"username":"anna","hostname":"PC1","domainname":"CORP","success":true}`,
			[]string{"smb_connection INFO 10.0.0.5>10.0.0.9 username=anna auth_protocol=ntlm"}},
		"wrong NTLM password": {"ntlm", to("10.0.0.9", 445) + `"username":"anna","success":false}`,
			[]string{"auth_failure LOW 10.0.0.5>10.0.0.9 username=anna method=ntlm"}},
		"admin share": {"smb_mapping", to("10.0.0.9", 445) + `"path":"\\\\srv1\\ADMIN$","share_type":"DISK"}`,
			[]string{`smb_connection INFO 10.0.0.5>10.0.0.9 share=\\srv1\ADMIN$`}},
		"remote desktop": {"rdp", to("10.0.0.9", 3389) + `"cookie":"anna","result":"encrypted","security_protocol":"HYBRID"}`,
			[]string{"rdp_connection INFO 10.0.0.5>10.0.0.9 username=anna"}},
		"SSH": {"ssh", to("10.0.0.9", 22) + `"version":2,"auth_success":true,"auth_attempts":1,"client":"SSH-2.0-OpenSSH_9.6","server":"SSH-2.0-OpenSSH_8.9"}`,
			[]string{"ssh_connection INFO 10.0.0.5>10.0.0.9 auth_protocol=ssh signed_in=true"}},
		"file": {"files", to("203.0.113.9", 80) + `"fuid":"F1","source":"HTTP","depth":0,"analyzers":["SHA1"],"mime_type":"application/x-dosexec","filename":"a.exe","sha1":"` + sumA + `"}`,
			[]string{"network_file INFO 10.0.0.5>203.0.113.9 filename=a.exe hash=" + sumA}},
		"old file record": {"files", fmt.Sprintf(`{"ts":%f,"fuid":"F1","tx_hosts":["203.0.113.9"],"rx_hosts":["10.0.0.5"],"source":"HTTP","sha1":"%s"}`, ts, sumA),
			[]string{"network_file INFO 10.0.0.5>203.0.113.9 hash=" + sumA}},
		"notice": {"notice", to("203.0.113.9", 443) + `"proto":"tcp","note":"Heartbleed::SSL_Heartbeat_Attack_Success","msg":"An OpenSSL heartbleed attack was detected","src":"10.0.0.5","dst":"203.0.113.9","p":443,"actions":["Notice::ACTION_LOG"]}`,
			[]string{"external_finding HIGH 10.0.0.5>203.0.113.9 rule=Heartbleed::SSL_Heartbeat_Attack_Success vendor_level=notice"}},
		"notice about a scan": {"notice", fmt.Sprintf(`{"ts":%f,"note":"Scan::Port_Scan","msg":"10.0.0.5 scanned 15 ports","src":"10.0.0.5","dst":"10.0.0.9"}`, ts),
			[]string{"external_finding LOW 10.0.0.5>10.0.0.9 rule=Scan::Port_Scan vendor_level=notice"}},
		"password guesser": {"notice", fmt.Sprintf(`{"ts":%f,"note":"SSH::Password_Guessing","msg":"10.0.0.5 appears to be guessing","src":"10.0.0.5"}`, ts),
			[]string{"external_finding MEDIUM 10.0.0.5> rule=SSH::Password_Guessing vendor_level=notice"}},
		"own list": {"intel", to("203.0.113.9", 443) + `"seen.indicator":"203.0.113.9","seen.indicator_type":"Intel::ADDR","seen.where":"Conn::IN_RESP","matched":["Intel::ADDR"],"sources":["my list"]}`,
			[]string{"external_finding MEDIUM 10.0.0.5>203.0.113.9 rule=Listed addr: 203.0.113.9 vendor_level=intel"}},
		"another log": {"weird", to("10.0.0.9", 1) + `"name":"x"}`, nil},
	} {
		for form, f := range map[string]struct{ file, line string }{
			"own file":     {c.log + ".log", c.line},
			"all together": {"all.log", `{"_path":"` + c.log + `",` + c.line[1:]},
		} {
			events, ok := NewZeekCollector(f.file, "").file(f.file).read(f.line, zerolog.Nop())
			if !ok {
				t.Errorf("%s, %s: not read", name, form)
			}
			wantShape(t, name+", "+form, events, c.want...)
			for _, e := range events {
				if d := e.Timestamp.Sub(time.Unix(int64(ts), 0)); d < -time.Second || d > time.Second {
					t.Errorf("%s: time is %s off", name, d)
				}
			}
		}
	}
}

// The certificate and the handshake come from two files, in any order.
// Tunnels put raw bytes into names. A name that is only strange stays out.
func TestLookupNameWithRawBytes(t *testing.T) {
	long := strings.Repeat(`\xBC`, 200) + ".t.tunnel.example"
	for name, want := range map[string]string{
		"Shop.Example.":                    "shop.example",
		`0a\xbc\xFDz.t.tunnel.example`:     "0abcfdz.t.tunnel.example",
		`0a\xbc "\xfd\\.t.tunnel.example`:  "0abcfd.t.tunnel.example",
		"Anna's iPhone._device-info.local": "",
		`<script>.example`:                 "",
		"":                                 "",
	} {
		if got := lookupName(name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	if got := lookupName(long); len(got) != 253 || !strings.HasSuffix(got, "bcbc.t.tunnel.example") {
		t.Errorf("%d %q", len(got), got)
	}
	for kind, line := range map[string]string{
		"zeek":     `{"id.orig_h":"10.0.0.5","id.orig_p":4000,"id.resp_h":"10.0.0.1","id.resp_p":53,"proto":"udp","query":"0a\\xbc\\xfd.t.tunnel.example","qtype_name":"NULL"}`,
		"suricata": `{"event_type":"dns","src_ip":"10.0.0.5","src_port":4000,"dest_ip":"10.0.0.1","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"0a\\xbc\\xfd.t.tunnel.example","rrtype":"NULL"}}`,
	} {
		read := NewSuricataCollector("", "").read
		if kind == "zeek" {
			read = NewZeekCollector("", "").file("dns.log").read
		}
		events, ok := read(line, zerolog.Nop())
		if !ok || len(events) != 1 || events[0].Details["domain"] != "0abcfd.t.tunnel.example" || events[0].Details["query_type"] != "NULL" {
			t.Errorf("%s: %v %v", kind, events, ok)
		}
	}
}

func TestZeekCertificateFindsItsServer(t *testing.T) {
	after := time.Now().Add(49 * time.Hour).Unix()
	cert := fmt.Sprintf(`{"ts":%d,"fingerprint":"%s","certificate.version":3,"certificate.serial":"01","certificate.subject":"CN=nas.home","certificate.issuer":"CN=nas.home","certificate.not_valid_before":1.6e9,"certificate.not_valid_after":%d.0,"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha256WithRSAEncryption","certificate.key_type":"rsa","certificate.key_length":2048}`, time.Now().Unix(), sumA, after)
	hello := func(server string) string {
		return fmt.Sprintf(`{"ts":%d,"uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":51000,"id.resp_h":"%s","id.resp_p":443,"version":"TLSv13","cert_chain_fps":["%s"]}`, time.Now().Unix(), server, sumA)
	}
	for _, c := range []struct {
		server string
		order  []string
		want   string
	}{
		{"10.0.0.9", []string{"x509", "ssl"}, " fingerprint=" + sumA + " issuer=CN=nas.home self_signed=true days_until_expiry=2 key_algorithm=RSA"},
		{"10.0.0.9", []string{"ssl", "x509"}, " fingerprint=" + sumA + " issuer=CN=nas.home self_signed=true days_until_expiry=2 key_algorithm=RSA"},
		// The expiry and the key of somebody else's server is not our business.
		{"203.0.113.9", []string{"x509", "ssl"}, " fingerprint=" + sumA + " issuer=CN=nas.home self_signed=true"},
	} {
		z := NewZeekCollector("logs", "")
		var got []*core.SecurityEvent
		for range 3 { // the same certificate is reported once
			for _, log := range c.order {
				line := cert
				if log == "ssl" {
					line = hello(c.server)
				}
				events, ok := z.file(log+".log").read(line, zerolog.Nop())
				if !ok {
					t.Fatal("not read:", log)
				}
				for _, e := range events {
					if e.Type == "certificate_event" {
						got = append(got, e)
					}
				}
			}
		}
		wantShape(t, strings.Join(c.order, ", "), got, "certificate_event INFO 10.0.0.5>"+c.server+" domain=nas.home"+c.want)
	}
}

// Zeek's own check counts for servers in the internet, and only when the
// computer went on.
func TestZeekUnknownAuthority(t *testing.T) {
	hello := func(from, server, established, status string) string {
		return fmt.Sprintf(`{"ts":%d,"uid":"C1","id.orig_h":"%s","id.orig_p":51000,"id.resp_h":"%s","id.resp_p":443,"version":"TLSv12","server_name":"api.example","established":%s,"cert_chain_fps":["%s"],"validation_status":"%s"}`, time.Now().Unix(), from, server, established, sumA, status)
	}
	const unknown = "unable to get local issuer certificate"
	for name, c := range map[string]struct {
		line string
		want int
	}{
		"went on":            {hello("10.0.0.5", "203.0.113.9", "true", unknown), 1},
		"own root sent too":  {hello("10.0.0.5", "203.0.113.9", "true", "self-signed certificate in certificate chain"), 1},
		"turned away":        {hello("10.0.0.5", "203.0.113.9", "false", unknown), 0},
		"good":               {hello("10.0.0.5", "203.0.113.9", "true", "ok"), 0},
		"vouches for itself": {hello("10.0.0.5", "203.0.113.9", "true", "self signed certificate"), 0},
		"ran out":            {hello("10.0.0.5", "203.0.113.9", "true", "certificate has expired"), 0},
		"inside":             {hello("10.0.0.5", "10.0.0.9", "true", unknown), 0},
		"a visitor":          {hello("198.51.100.7", "203.0.113.9", "true", unknown), 0},
	} {
		z, found := NewZeekCollector("logs", ""), 0
		for range 2 {
			events, ok := z.file("ssl.log").read(c.line, zerolog.Nop())
			if !ok {
				t.Fatal(name, "not read")
			}
			for _, e := range events {
				if e.Details["chain_status"] != nil {
					if found++; e.Type != "certificate_event" || e.Details["domain"] != "api.example" {
						t.Error(name, e)
					}
				}
			}
		}
		if found != c.want {
			t.Errorf("%s: %d times", name, found)
		}
	}
}

func TestCertificateThatIsNotValidYet(t *testing.T) {
	now := time.Now().UTC()
	for name, c := range map[string]struct {
		server string
		start  time.Time
		want   any
	}{
		"tomorrow":             {"10.0.0.9", now.Add(30 * time.Hour), 2.0},
		"a clock that is slow": {"10.0.0.9", now.Add(5 * time.Minute), nil},
		"valid":                {"10.0.0.9", now.Add(-time.Hour), nil},
		"ends before it":       {"10.0.0.9", now.AddDate(1, 0, 0), nil},
		"somebody else's":      {"203.0.113.9", now.Add(30 * time.Hour), nil},
	} {
		events, ok := suricataEvents(t, fmt.Sprintf(`{"timestamp":%q,"event_type":"tls","src_ip":"10.0.0.5","src_port":51000,"dest_ip":%q,"dest_port":443,"proto":"TCP","tls":{"subject":"CN=nas.home","issuerdn":"CN=CA","fingerprint":"","notbefore":%q,"notafter":%q}}`,
			now.Format(time.RFC3339), c.server, c.start.Format("2006-01-02T15:04:05"), now.AddDate(0, 6, 0).Format("2006-01-02T15:04:05")))
		if !ok || len(events) == 0 || events[len(events)-1].Type != "certificate_event" || events[len(events)-1].Details["days_until_valid"] != c.want {
			t.Errorf("%s: %v %v", name, ok, events)
		}
	}
}

// A certificate of six days always ends soon, so its whole life is given too.
func TestCertificateLife(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for name, c := range map[string]struct {
		server     string
		start, end time.Time
		want       any
	}{
		"six days":           {"10.0.0.9", now.Add(-time.Hour), now.Add(6*24*time.Hour - time.Hour), 6},
		"a year":             {"10.0.0.9", now.AddDate(0, 0, -360), now.AddDate(0, 0, 5), 365},
		"start unknown":      {"10.0.0.9", time.Time{}, now.Add(49 * time.Hour), nil},
		"ends before it":     {"10.0.0.9", now.AddDate(0, 0, 9), now.AddDate(0, 0, 5), nil},
		"somebody else's":    {"203.0.113.9", now.Add(-time.Hour), now.Add(143 * time.Hour), nil},
		"start in year 9999": {"10.0.0.9", time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), now.Add(49 * time.Hour), nil},
	} {
		stamp, unix := "", "null"
		if !c.start.IsZero() {
			stamp, unix = c.start.Format("2006-01-02T15:04:05"), fmt.Sprintf("%d.0", c.start.Unix())
		}
		suricata, ok := suricataEvents(t, fmt.Sprintf(`{"timestamp":%q,"event_type":"tls","src_ip":"10.0.0.5","src_port":51000,"dest_ip":%q,"dest_port":443,"proto":"TCP","tls":{"subject":"CN=nas.home","issuerdn":"CN=CA","fingerprint":"cf:23:df:22:07:d9:9a:74:fb:e1:69:e3:eb:a0:35:e6:33:b6:5d:94","sni":"nas.home","version":"TLS 1.3","notbefore":%q,"notafter":%q}}`,
			now.Format(time.RFC3339), c.server, stamp, c.end.Format("2006-01-02T15:04:05")))
		if !ok {
			t.Fatal(name, "not read")
		}
		z := NewZeekCollector("logs", "")
		_, _ = z.file("x509.log").read(fmt.Sprintf(`{"ts":%d,"fingerprint":"%s","certificate.subject":"CN=nas.home","certificate.issuer":"CN=CA","certificate.not_valid_before":%s,"certificate.not_valid_after":%d.0}`, now.Unix(), sumA, unix, c.end.Unix()), zerolog.Nop())
		zeek, _ := z.file("ssl.log").read(fmt.Sprintf(`{"ts":%d,"uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":51000,"id.resp_h":"%s","id.resp_p":443,"version":"TLSv13","cert_chain_fps":["%s"]}`, now.Unix(), c.server, sumA), zerolog.Nop())
		for tool, events := range map[string][]*core.SecurityEvent{"Suricata": suricata, "Zeek": zeek} {
			found := false
			for _, e := range events {
				if e.Type == "certificate_event" {
					if found = true; e.Details["lifetime_days"] != c.want {
						t.Errorf("%s, %s: %v, not %v", tool, name, e.Details["lifetime_days"], c.want)
					}
				}
			}
			if !found {
				t.Errorf("%s, %s: no certificate", tool, name)
			}
		}
	}
}

// Names, addresses and texts come from strangers.
func TestSensorRecordsWithHostileValues(t *testing.T) {
	flow := `{"event_type":"flow","src_ip":"10.0.0.5","src_port":1,"dest_ip":"10.0.0.9","dest_port":2,"proto":"TCP","flow":{"bytes_toserver":1,"bytes_toclient":1}}`
	for name, line := range map[string]string{
		"no address":       strings.Replace(flow, `"10.0.0.5"`, `"evil.example"`, 1),
		"address as list":  strings.Replace(flow, `"10.0.0.5"`, `["10.0.0.5"]`, 1),
		"port too large":   strings.Replace(flow, `"dest_port":2`, `"dest_port":70000`, 1),
		"no flow":          strings.Replace(flow, `"flow":{`, `"other":{`, 1),
		"no type":          strings.Replace(flow, `"event_type":"flow",`, "", 1),
		"type is a number": strings.Replace(flow, `"flow",`, `7,`, 1),
		"cut":              flow[:60],
		"list":             "[" + flow + "]",
		"empty":            "{}",
		"null":             "null",
		"no level":         `{"event_type":"alert","src_ip":"10.0.0.5","dest_ip":"10.0.0.9","alert":{"signature":"x"}}`,
	} {
		events, ok := suricataEvents(t, line)
		if name == "type is a number" && ok && len(events) == 0 {
			continue // an unknown kind, which is counted
		}
		if ok || len(events) != 0 {
			t.Errorf("%s: ok=%t %v", name, ok, shape(events))
		}
	}
	odd := `{"event_type":"dns","src_ip":"10.0.0.5","src_port":1,"dest_ip":"10.0.0.53","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":%q,"rrtype":"A"}}`
	for _, name := range []string{"", ".", "a b.example", "<script>.example", "a\n\x1b[31m.example", strings.Repeat("a.", 300)} {
		if events, ok := suricataEvents(t, strings.ReplaceAll(fmt.Sprintf(odd, name), `\x1b`, `\u001b`)); !ok || len(events) != 0 {
			t.Errorf("%q: ok=%t %v", name, ok, shape(events))
		}
	}
	negative, _ := suricataEvents(t, strings.Replace(flow, `"bytes_toserver":1`, `"bytes_toserver":-5`, 1))
	if len(negative) != 1 || negative[0].Details["bytes_out"] != nil {
		t.Error("a negative size was used:", shape(negative))
	}
	future, _ := suricataEvents(t, strings.Replace(flow, `{`, `{"timestamp":"2099-01-01T00:00:00.000000+0000",`, 1))
	if len(future) != 1 || time.Until(future[0].Timestamp) > time.Minute {
		t.Error("the time of a wrong clock was used")
	}
	if events, ok := NewZeekCollector("conn.log", "").file("conn.log").read("#separator \\x09", zerolog.Nop()); ok || events != nil {
		t.Error("the tab format was accepted")
	}
}

func TestZeekFolderIsFollowed(t *testing.T) {
	old := collectorRetry
	collectorRetry = 20 * time.Millisecond
	t.Cleanup(func() { collectorRetry = old })
	dir := t.TempDir()
	line := func(port int) string {
		return fmt.Sprintf(`{"ts":%d,"uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":51000,"id.resp_h":"10.0.0.9","id.resp_p":%d,"proto":"tcp","conn_state":"SF","orig_bytes":1,"resp_bytes":1}`+"\n", time.Now().Unix(), port)
	}
	appendTo(t, filepath.Join(dir, "conn.log"), line(1)) // from before
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "zeek", LogPath: dir}}}
	m, events := eventsOf(t, cfg)
	ports := func() (out []string) {
		for _, e := range events() {
			if e.Type == "network_connection" {
				out = append(out, fmt.Sprint(e.Details["dest_port"]))
			}
		}
		return out
	}
	appendTo(t, filepath.Join(dir, "conn.log"), line(2))
	waitFor(t, "the first line", func() bool { return len(ports()) == 1 })
	// A log that Zeek creates later is read from its start.
	appendTo(t, filepath.Join(dir, "dns.log"), fmt.Sprintf(`{"ts":%d,"uid":"C2","id.orig_h":"10.0.0.5","id.orig_p":51000,"id.resp_h":"10.0.0.53","id.resp_p":53,"proto":"udp","query":"a.example","qtype_name":"A"}`+"\n", time.Now().Unix()))
	waitFor(t, "the lookup", func() bool {
		for _, e := range events() {
			if e.Type == "dns_query" {
				return true
			}
		}
		return false
	})
	// Rotation takes the log away. Zeek creates the next one with its next record.
	if err := os.Rename(filepath.Join(dir, "conn.log"), filepath.Join(dir, "conn.old")); err != nil {
		t.Skip("this system does not rename open files:", err)
	}
	time.Sleep(600 * time.Millisecond)
	if e := m.FileEvidence(); e.Impaired != 0 {
		t.Error("a rotated log counts as a fault")
	}
	appendTo(t, filepath.Join(dir, "conn.log"), line(3)+`{"_path":"weird","ts":1}`+"\n")
	waitFor(t, "the line after the rotation", func() bool { p := ports(); return len(p) == 2 && p[1] == "3" })
	waitFor(t, "the count of other records", func() bool { return m.FileEvidence().Skipped["zeek weird"] == 1 })
	rows := m.SourceCoverage(cfg, time.Now()).Rows
	if len(rows) != 1 || rows[0].Kind != "zeek" || rows[0].State != "fresh" || rows[0].Lines == nil || *rows[0].Lines < 3 {
		t.Errorf("%+v", rows)
	}
}

func TestSuricataFileIsFollowed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	appendTo(t, path, "")
	m, events := eventsOf(t, core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "suricata", LogPath: path}}})
	appendTo(t, path, `{"event_type":"alert","src_ip":"203.0.113.9","src_port":1,"dest_ip":"10.0.0.9","dest_port":80,"proto":"TCP","alert":{"signature":"x","severity":2,"gid":1,"signature_id":3}}`+"\nnot json\n"+`{"event_type":"stats"}`+"\n")
	waitFor(t, "the alert", func() bool { return len(events()) == 1 && m.FileEvidence().Lines == 3 })
	e := m.FileEvidence()
	if e.Unconfirmed != 1 || e.Skipped["suricata stats"] != 1 || events()[0].Details["connection"] != "203.0.113.9:1 to 10.0.0.9:80 (TCP)" {
		t.Errorf("%+v %+v", e, events()[0].Details)
	}
}

func FuzzSensorRecords(f *testing.F) {
	f.Add(`{"event_type":"tls","src_ip":"10.0.0.5","dest_ip":"10.0.0.9","tls":{"sni":"a","ja3":{"hash":1}}}`, "conn")
	f.Add(`{"ts":1.5,"id.orig_h":"10.0.0.5","id.resp_h":"10.0.0.9","proto":"tcp","answers":[1,null]}`, "dns")
	f.Fuzz(func(t *testing.T, line, log string) {
		suricata, zeek := NewSuricataCollector("eve.json", ""), NewZeekCollector("x", "")
		a, _ := suricata.read(line, zerolog.Nop())
		for _, e := range a {
			if _, err := e.Marshal(); err != nil {
				t.Error(err)
			}
		}
		zeek.file(log+".log").read(line, zerolog.Nop())
	})
}
