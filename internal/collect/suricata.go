package collect

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// suricataRecords has one reader for each event_type of eve.json that holds
// something to check.
var suricataRecords = map[string]sensorRecord{
	"alert": suricataAlert, "flow": suricataFlow, "dns": suricataDNS, "tls": suricataTLS,
	"http": suricataHTTP, "krb5": suricataKerberos, "smb": suricataSMB, "rdp": suricataRDP,
	"ssh": suricataSSH, "fileinfo": suricataFile,
}

// SuricataCollector follows eve.json.
type SuricataCollector struct{ SensorCollector }

func NewSuricataCollector(path, tag string) *SuricataCollector {
	return &SuricataCollector{SensorCollector{
		kind: "suricata", path: path, tag: cmp.Or(tag, "suricata"), state: newSensorState("suricata"), readers: suricataRecords,
		named: func(r record) string { return r.text("event_type") },
	}}
}

func (c *SuricataCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	stop, err := c.follow(ctx, c.path, bus, logger)
	c.stop = stop
	return err
}

func suricataPair(r record) (sensorPair, bool) {
	p := sensorPair{source: ipOnly(r.text("src_ip")), dest: ipOnly(r.text("dest_ip")), protocol: strings.ToLower(r.text("proto")), flow: r.text("flow_id")}
	p.sourcePort, _ = r.number("src_port")
	p.destPort, _ = r.number("dest_port")
	return p, p.valid()
}

// towards turns the ends around when the record is an answer of the server.
func (p sensorPair) towards(port int) sensorPair {
	if p.sourcePort == port && p.destPort != port {
		p.source, p.dest, p.sourcePort, p.destPort = p.dest, p.source, p.destPort, p.sourcePort
	}
	return p
}

func suricataAlert(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	a := r.at("alert")
	p, ok := suricataPair(r)
	rule := a.text("signature")
	level, known := a.number("severity")
	if !ok || rule == "" || !known {
		return nil, false
	}
	severity := core.SeverityInfo
	switch level {
	case 1:
		severity = core.SeverityHigh
	case 2:
		severity = core.SeverityMedium
	case 3:
		severity = core.SeverityLow
	}
	// The rule sets name many things with level 1 that are against a house rule
	// and no attack. Their own second mark tells them apart.
	meta := a.at("metadata")
	switch mark := strings.Join(meta.list("signature_severity"), " "); {
	case strings.EqualFold(mark, "Informational"):
		severity = min(severity, core.SeverityLow)
	case strings.EqualFold(mark, "Minor"), a.text("category") == "Potential Corporate Privacy Violation":
		severity = min(severity, core.SeverityMedium)
	}
	action := a.text("action")
	if action == "blocked" && severity > core.SeverityLow {
		severity-- // Suricata stopped it
	}
	return []*core.SecurityEvent{p.finding(severity, rule, strconv.Itoa(level),
		"rule_id", strings.Trim(a.text("gid")+":"+a.text("signature_id"), ":"), "category", a.text("category"), "action", action,
		"techniques", strings.Join(meta.list("mitre_technique_id"), ", "), "application", r.text("app_proto"),
		"dest_host", sensorName(cmp.Or(r.at("tls").text("sni"), r.at("http").text("hostname"))), "host_id", r.text("host"))}, true
}

// TCP flags as in the packet.
const (
	flagSYN = 0x02
	flagRST = 0x04
)

func suricataFlow(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	f := r.at("flow")
	if !ok || f == nil {
		return nil, false
	}
	sent, known := f.number("bytes_toserver")
	received, answered := f.number("bytes_toclient")
	state := f.text("state")
	if tcp := r.at("tcp"); tcp != nil {
		// The byte counts hold the packet headers too, so a refusal is not empty.
		if flags, err := strconv.ParseUint(tcp.text("tcp_flags_tc"), 16, 16); err == nil && flags&flagSYN == 0 {
			switch {
			case flags == 0:
				state, received = "S0", 0
			case flags&flagRST != 0:
				state, received = "REJ", 0
			}
		}
	} else if p.protocol == "tcp" && received == 0 {
		state = "S0"
	}
	start, end := parseSensorTime(f.text("start")), parseSensorTime(f.text("end"))
	var took time.Duration
	if !start.IsZero() && end.After(start) {
		took = end.Sub(start)
	}
	application := r.text("app_proto")
	if application == "failed" {
		application = ""
	}
	return []*core.SecurityEvent{p.connection(state, start, took, sent, received, known && answered, application)}, true
}

// suricataDNS reads the versions 1 to 3 of the record. Questions are lookups. Of
// the answers only the refusals say more.
func suricataDNS(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	d := r.at("dns")
	if !ok || d == nil {
		return nil, false
	}
	p = p.towards(53)
	name, kind := d.text("rrname"), d.text("rrtype")
	if asked, _ := d["queries"].([]any); len(asked) > 0 {
		q, _ := asked[0].(map[string]any)
		name, kind = record(q).text("rrname"), record(q).text("rrtype")
	} else if q, _ := d["query"].([]any); len(q) > 0 { // in alerts and old versions
		first, _ := q[0].(map[string]any)
		name, kind = record(first).text("rrname"), record(first).text("rrtype")
	}
	name = lookupName(name)
	answer := d.text("rcode")
	switch d.text("type") {
	case "query", "request":
		if name == "" {
			return nil, true // the root, or bytes that are no name
		}
		return []*core.SecurityEvent{p.lookup("dns_query", name, kind, "", -1)}, true
	case "answer", "response":
		if name == "" || answer == "" || answer == "NOERROR" {
			return nil, true
		}
		return []*core.SecurityEvent{p.lookup("dns_response", name, kind, answer, -1)}, true
	}
	return nil, false
}

func suricataTLS(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	t := r.at("tls")
	if !ok || t == nil {
		return nil, false
	}
	p.name = sensorName(t.text("sni"))
	version := tlsVersion(t.text("version"))
	if version == "UNDETERMINED" {
		version = ""
	}
	events := []*core.SecurityEvent{p.event("tls_handshake", core.SeverityInfo, "TLS handshake with "+cmp.Or(p.name, p.dest),
		"server_name", p.name, "tls_version", version, "ja3", hexOnly(t.at("ja3").text("hash")), "ja3s", hexOnly(t.at("ja3s").text("hash")),
		"ja4", ja4Only(t.text("ja4")), "fingerprint", fingerprint(t.text("fingerprint")))}
	events = append(events, s.contact(p, p.name, "TLS")...)
	return append(events, s.certificate(p, fingerprint(t.text("fingerprint")), t.text("subject"), cmp.Or(t.text("issuerdn"), t.text("issuer")),
		parseSensorTime(t.text("notbefore")), parseSensorTime(t.text("notafter")))...), true
}

func suricataHTTP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	h := r.at("http")
	if !ok || h == nil {
		return nil, false
	}
	return s.contact(p, h.text("hostname"), "HTTP"), true
}

func suricataKerberos(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	k := r.at("krb5")
	if !ok || k == nil {
		return nil, false
	}
	p = p.towards(88)
	said := k.text("msg_type")
	if said == "KRB_ERROR" {
		return kerberosError(p, k.text("cname"), k.text("error_code"), strings.Contains(k.text("failed_request"), "AS_REQ")), true
	}
	ticket := ""
	switch said {
	case "KRB_AS_REP":
		ticket = "AS"
	case "KRB_TGS_REP":
		ticket = "TGS"
	default:
		return nil, true // the question; its answer follows
	}
	return []*core.SecurityEvent{p.event("kerberos_event", core.SeverityInfo, ticket+" ticket", "ticket_type", ticket, "auth_protocol", "kerberos",
		"username", k.text("cname"), "service_name", k.text("sname"), "encryption_type", cmp.Or(k.text("ticket_encryption"), k.text("encryption")))}, true
}

// kerberosError is a wrong password only with PREAUTH_FAILED. Every computer
// gets PREAUTH_REQUIRED all day.
func kerberosError(p sensorPair, user, code string, signIn bool) []*core.SecurityEvent {
	if !signIn || !strings.Contains(strings.ToUpper(code), "PREAUTH_FAILED") {
		return nil
	}
	return p.failedSignIn(user, "kerberos", code)
}

func suricataSMB(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	m := r.at("smb")
	if !ok || m == nil {
		return nil, false
	}
	p = p.towards(445).towards(139)
	status := m.text("status")
	if n := m.at("ntlmssp"); n.text("user") != "" {
		if status == "STATUS_LOGON_FAILURE" || status == "STATUS_WRONG_PASSWORD" {
			return p.failedSignIn(n.text("user"), "ntlm", status), true
		}
		if status == "STATUS_SUCCESS" {
			return s.fileShare(p, n.text("user"), "ntlm", ""), true
		}
		return nil, true
	}
	if share := m.text("share"); share != "" && status == "STATUS_SUCCESS" {
		return s.fileShare(p, "", "", share), true
	}
	return nil, true
}

// fileShare is a computer that signed in to another one for its files. Programs
// open the same share again and again.
func (s *sensorState) fileShare(p sensorPair, user, method, share string) []*core.SecurityEvent {
	if !s.once("share "+p.source+" "+p.dest+" "+user+" "+method+" "+share, 10*time.Minute) {
		return nil
	}
	return []*core.SecurityEvent{p.event("smb_connection", core.SeverityInfo, "file sharing "+p.String(), "username", user, "auth_protocol", method, "share", share)}
}

func suricataRDP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	d := r.at("rdp")
	if !ok || d == nil {
		return nil, false
	}
	p = p.towards(3389)
	if !slices.Contains([]string{"connect_response", "tls_handshake", "initial_response"}, d.text("event_type")) {
		return nil, true // one connection has several records
	}
	return s.remoteDesktop(p, ""), true
}

func (s *sensorState) remoteDesktop(p sensorPair, user string) []*core.SecurityEvent {
	if !s.once("rdp "+p.source+" "+p.dest+" "+user, 10*time.Minute) {
		return nil
	}
	return []*core.SecurityEvent{p.event("rdp_connection", core.SeverityInfo, "remote desktop "+p.String(), "username", user)}
}

func suricataSSH(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	h := r.at("ssh")
	if !ok || h == nil {
		return nil, false
	}
	return []*core.SecurityEvent{p.event("ssh_connection", core.SeverityInfo, "SSH "+p.String(),
		"client_software", h.at("client").text("software_version"), "server_software", h.at("server").text("software_version"),
		"hassh", hexOnly(h.at("client", "hassh").text("hash")), "auth_protocol", "ssh")}, true
}

func suricataFile(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := suricataPair(r)
	f := r.at("fileinfo")
	if !ok || f == nil {
		return nil, false
	}
	return s.file(p, f.text("filename"), f.text("magic"), f, r.text("app_proto")), true
}

// file is a file on the wire. Without a checksum there is nothing to compare.
func (s *sensorState) file(p sensorPair, name, kind string, sums record, application string) []*core.SecurityEvent {
	md5, sha1, sha256 := hexOnly(sums.text("md5")), hexOnly(sums.text("sha1")), hexOnly(sums.text("sha256"))
	sum := cmp.Or(sha256, sha1, md5)
	if sum == "" || !s.once("file "+sum+" "+p.source+" "+p.dest, time.Hour) {
		return nil
	}
	name, _, _ = strings.Cut(name, "?") // what follows can be a secret
	name = baseName(name)
	return []*core.SecurityEvent{p.event("network_file", core.SeverityInfo, "file "+p.String(), "filename", name, "file_type", kind,
		"hash", sum, "md5", md5, "sha1", sha1, "sha256", sha256, "application", application)}
}

// hexOnly keeps a checksum and nothing else.
func hexOnly(s string) string {
	s = strings.ToLower(s)
	if len(s) != 32 && len(s) != 40 && len(s) != 64 || strings.Trim(s, "0123456789abcdef") != "" {
		return ""
	}
	return s
}

func fingerprint(s string) string { return hexOnly(strings.ReplaceAll(s, ":", "")) }

// ja4Only keeps "t13d1516h2_8daaf6152771_b186095e22b6".
func ja4Only(s string) string {
	parts := strings.Split(s, "_")
	if len(parts) != 3 || len(parts[0]) != 10 || len(parts[1]) != 12 || len(parts[2]) != 12 ||
		strings.Trim(s, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "" {
		return ""
	}
	return s
}
