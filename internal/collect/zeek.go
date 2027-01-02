package collect

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// zeekLogs has one reader for each log that holds something to check, by its
// name without ".log".
var zeekLogs = map[string]sensorRecord{
	"conn": zeekConn, "dns": zeekDNS, "ssl": zeekTLS, "x509": zeekCertificate, "http": zeekHTTP,
	"kerberos": zeekKerberos, "ntlm": zeekNTLM, "smb_mapping": zeekShare, "rdp": zeekRDP, "ssh": zeekSSH,
	"files": zeekFile, "notice": zeekNotice, "intel": zeekIntel,
}

// ZeekCollector follows the folder with the current logs of Zeek, or one file.
type ZeekCollector struct{ SensorCollector }

func NewZeekCollector(path, tag string) *ZeekCollector {
	return &ZeekCollector{SensorCollector{kind: "zeek", path: path, tag: cmp.Or(tag, "zeek"), state: newSensorState("zeek"), readers: zeekLogs}}
}

// zeekLog is one log of the folder. It shares what the source remembers.
type zeekLog struct {
	SensorCollector
	at string
}

func (f *zeekLog) Name() string { return "zeek:" + f.at }
func (f *zeekLog) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	stop, err := f.follow(ctx, f.at, bus, logger)
	f.stop = stop
	return err
}

func (c *ZeekCollector) file(path string) *zeekLog {
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	f := &zeekLog{at: path, SensorCollector: SensorCollector{kind: c.kind, path: path, tag: c.tag, state: c.state, readers: c.readers}}
	f.named = func(r record) string { return cmp.Or(r.text("_path"), name) } // one file can hold all logs
	return f
}

func (c *ZeekCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	info, err := os.Stat(c.path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		f := c.file(c.path)
		err := f.Start(ctx, bus, logger)
		c.stop = f.stop
		return err
	}
	// Zeek creates a log with its first record and takes it away at every
	// rotation. So a missing one is no fault, and the folder is watched instead.
	witness, _ := ctx.Value(sourceWitnessKey{}).(*sourceWitness)
	ctx, cancel := context.WithCancel(context.WithValue(context.WithValue(ctx, mayVanishKey{}, true), sourceWitnessKey{}, (*sourceWitness)(nil)))
	var files []Collector
	stop := func() {
		cancel()
		for _, f := range files {
			_ = f.Stop()
		}
	}
	for name := range c.readers {
		f := c.file(filepath.Join(c.path, name+".log"))
		f.seen = witness
		var running Collector = f
		if err := f.Start(ctx, bus, logger); errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			running = retryCollector(ctx, f, bus, logger, err)
		} else if err != nil {
			stop()
			return err
		}
		files = append(files, running)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer witness.stop()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			witness.check(!c.readable(), false, false)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	c.stop = func() { stop(); <-done }
	return nil
}

// readable reports whether the folder holds the log that Zeek always writes, and
// whether every log in it can be opened.
func (c *ZeekCollector) readable() bool {
	if _, err := os.Stat(c.path); err != nil {
		return false
	}
	for name := range c.readers {
		f, err := os.Open(filepath.Join(c.path, name+".log"))
		if err == nil {
			f.Close()
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

func zeekPair(r record) (sensorPair, bool) {
	p := sensorPair{source: ipOnly(r.text("id.orig_h")), dest: ipOnly(r.text("id.resp_h")), protocol: strings.ToLower(r.text("proto")), flow: r.text("uid")}
	p.sourcePort, _ = r.number("id.orig_p")
	p.destPort, _ = r.number("id.resp_p")
	return p, p.valid()
}

func zeekTCP(r record) (sensorPair, bool) {
	p, ok := zeekPair(r)
	p.protocol = cmp.Or(p.protocol, "tcp")
	return p, ok
}

func seconds(r record, key string) time.Duration {
	v, _ := r[key].(float64)
	if v <= 0 || v > 1e8 {
		return 0
	}
	return time.Duration(v * float64(time.Second))
}

func zeekConn(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekPair(r)
	if !ok || p.protocol == "" {
		return nil, false
	}
	if p.protocol == "icmp" { // the two ports are the kind of message
		p.sourcePort, p.destPort = 0, 0
	}
	state := r.text("conn_state")
	sent, a := r.number("orig_bytes")
	received, b := r.number("resp_bytes")
	known := a && b
	if state == "S0" || state == "REJ" { // Zeek leaves the counts out
		received, known = 0, true
	}
	return []*core.SecurityEvent{p.connection(state, sensorTime(r), seconds(r, "duration"), sent, received, known, r.text("service"))}, true
}

func zeekDNS(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekPair(r)
	if !ok {
		return nil, false
	}
	name := lookupName(r.text("query"))
	if name == "" {
		return nil, true
	}
	size := -1
	if answers, ok := r["answers"].([]any); ok {
		size = 0
		for _, answer := range answers {
			text, _ := answer.(string)
			size += len(text)
		}
	}
	return []*core.SecurityEvent{p.lookup("dns_query", name, r.text("qtype_name"), r.text("rcode_name"), size)}, true
}

func zeekTLS(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	if !ok {
		return nil, false
	}
	p.name = sensorName(r.text("server_name"))
	more := []string{"server_name", p.name, "tls_version", tlsVersion(r.text("version")), "ja3", hexOnly(r.text("ja3")), "ja3s", hexOnly(r.text("ja3s")), "ja4", ja4Only(r.text("ja4"))}
	if insideNetwork(p.dest) { // somebody here can change it
		more = append(more, "cipher_suite", r.text("cipher"))
	}
	var prints []string
	for _, print := range r.list("cert_chain_fps") {
		if print = hexOnly(print); print != "" {
			prints = append(prints, print)
		}
	}
	if len(prints) > 0 {
		more = append(more, "fingerprint", prints[0])
	}
	events := []*core.SecurityEvent{p.event("tls_handshake", core.SeverityInfo, "TLS handshake with "+cmp.Or(p.name, p.dest), more...)}
	events = append(events, s.contact(p, p.name, "TLS")...)
	events = append(events, s.unknownAuthority(p, r)...)
	if len(prints) == 0 {
		return events, true
	}
	s.mu.Lock()
	cert, read := s.certs.Get(prints[0])
	if !read {
		s.waiting.Add(prints[0], p)
	}
	s.mu.Unlock()
	if read {
		events = append(events, s.zeekCert(p, cert)...)
	}
	return events, true
}

// zeekUnknownAuthority are the results of OpenSSL, old and new, for a chain that
// ends at nobody whom Zeek trusts. A certificate that vouches for itself, one
// that ran out and the other results are left to the checks of the certificate.
var zeekUnknownAuthority = []string{"unable to get local issuer certificate", "unable to get issuer certificate", "unable to verify the first certificate",
	"self signed certificate in certificate chain", "self-signed certificate in certificate chain"}

// unknownAuthority reports a server in the internet whose certificate Zeek could
// not trace to a known authority, when the computer inside went on all the same.
// Inside, companies have their own authority.
func (s *sensorState) unknownAuthority(p sensorPair, r record) []*core.SecurityEvent {
	status := strings.ToLower(r.text("validation_status"))
	name := cmp.Or(p.name, p.dest)
	if r["established"] != true || !insideNetwork(p.source) || insideNetwork(p.dest) || !slices.Contains(zeekUnknownAuthority, status) || !s.once("authority "+name, 30*24*time.Hour) {
		return nil
	}
	return []*core.SecurityEvent{p.event("certificate_event", core.SeverityInfo, "certificate of "+name+" from an unknown authority", "domain", name, "server_name", p.name, "chain_status", status)}
}

// zeekCertificate keeps the certificate for the handshake that names it, as this
// log does not say which server showed it.
func zeekCertificate(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	print := hexOnly(r.text("fingerprint"))
	if print == "" {
		return nil, r.text("certificate.subject") != "" // Zeek before 4.1 writes no fingerprint
	}
	cert := record{"fingerprint": print} // keep only what is used
	for _, key := range []string{"certificate.subject", "certificate.issuer", "certificate.not_valid_before", "certificate.not_valid_after", "certificate.key_alg", "certificate.sig_alg", "certificate.key_length"} {
		cert[key] = r[key]
	}
	s.mu.Lock()
	s.certs.Add(print, cert)
	p, waits := s.waiting.Get(print)
	s.waiting.Remove(print)
	s.mu.Unlock()
	if !waits {
		return nil, true
	}
	return s.zeekCert(p, cert), true
}

func (s *sensorState) zeekCert(p sensorPair, cert record) []*core.SecurityEvent {
	date := func(key string) time.Time {
		if at, ok := cert[key].(float64); ok && at > 0 && at < 1<<40 {
			return time.Unix(int64(at), 0)
		}
		return parseSensorTime(cert.text(key))
	}
	key := cert.text("certificate.key_alg")
	switch {
	case strings.HasPrefix(key, "rsa"):
		key = "RSA"
	case strings.Contains(key, "ecPublicKey"):
		key = "ECDSA"
	}
	return s.certificate(p, cert.text("fingerprint"), cert.text("certificate.subject"), cert.text("certificate.issuer"), date("certificate.not_valid_before"), date("certificate.not_valid_after"),
		"key_algorithm", key, "key_size", cert.text("certificate.key_length"), "signature_algorithm", cert.text("certificate.sig_alg"))
}

func zeekHTTP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	if !ok {
		return nil, false
	}
	return s.contact(p, r.text("host"), "HTTP"), true
}

func zeekKerberos(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekPair(r)
	if !ok {
		return nil, false
	}
	ticket := r.text("request_type")
	user, _, _ := strings.Cut(r.text("client"), "/") // "anna/CORP.EXAMPLE"
	if success, known := r.yes("success"); known && !success {
		return kerberosError(p, user, r.text("error_msg"), ticket == "AS"), true
	} else if !known || ticket == "" {
		return nil, true // no answer was seen
	}
	return []*core.SecurityEvent{p.event("kerberos_event", core.SeverityInfo, ticket+" ticket", "ticket_type", ticket, "auth_protocol", "kerberos",
		"username", user, "service_name", r.text("service"), "encryption_type", r.text("cipher"))}, true
}

func zeekNTLM(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	if !ok {
		return nil, false
	}
	user := r.text("username")
	success, known := r.yes("success")
	switch {
	case user == "" || !known:
		return nil, true // a sign-in without a name, or one without an answer
	case !success:
		return p.failedSignIn(user, "ntlm", ""), true
	case p.destPort == 445 || p.destPort == 139:
		return s.fileShare(p, user, "ntlm", ""), true
	case p.destPort == 5985 || p.destPort == 5986:
		return []*core.SecurityEvent{p.event("winrm_connection", core.SeverityInfo, "remote shell "+p.String(), "username", user, "auth_protocol", "ntlm")}, true
	}
	return nil, true
}

func zeekShare(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	if !ok {
		return nil, false
	}
	path := r.text("path")
	if path == "" {
		return nil, true
	}
	return s.fileShare(p, "", "", path), true
}

func zeekRDP(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	if !ok {
		return nil, false
	}
	return s.remoteDesktop(p, strings.TrimPrefix(r.text("cookie"), "mstshash=")), true
}

func zeekSSH(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekTCP(r)
	if !ok {
		return nil, false
	}
	event := p.event("ssh_connection", core.SeverityInfo, "SSH "+p.String(), "client_software", r.text("client"), "server_software", r.text("server"),
		"hassh", hexOnly(r.text("hassh")), "auth_protocol", "ssh")
	if success, known := r.yes("auth_success"); known {
		event.Details["signed_in"] = success // Zeek guesses this from the sizes
	}
	return []*core.SecurityEvent{event}, true
}

func zeekFile(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	p, ok := zeekPair(r)
	if !ok { // Zeek before 5.1 writes lists: who sent it and who got it
		first := func(key string) string {
			if all := r.list(key); len(all) > 0 {
				return ipOnly(all[0])
			}
			return ""
		}
		p = sensorPair{source: first("rx_hosts"), dest: first("tx_hosts")}
		if !p.valid() {
			return nil, r.text("fuid") != ""
		}
	}
	if r.text("source") == "SSL" {
		return nil, true // certificates have their own log
	}
	return s.file(p, r.text("filename"), r.text("mime_type"), r, strings.ToLower(r.text("source"))), true
}

var (
	// quietNotice is about settings, or 1-SEC finds the same by itself: scans
	// come from conn.log, and intel.log names each listed address.
	quietNotice   = regexp.MustCompile(`^(Scan|SSL|CaptureLoss|PacketFilter|Software|Weird|Stats|Notice|Intel|FTP)::`)
	seriousNotice = regexp.MustCompile(`^(Heartbleed::SSL_Heartbeat_(Attack_Success|Many_Requests|Odd_Length)|TeamCymruMalwareHashRegistry::Match|SSH::Login_By_Password_Guesser|ATTACK::)`)
)

func zeekNotice(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	note := r.text("note")
	if note == "" {
		return nil, false
	}
	p, ok := zeekPair(r)
	if !ok {
		p = sensorPair{source: ipOnly(r.text("src")), dest: ipOnly(r.text("dst")), protocol: r.text("proto"), flow: r.text("uid")}
		p.destPort, _ = r.number("p")
	}
	severity := core.SeverityMedium
	if seriousNotice.MatchString(note) {
		severity = core.SeverityHigh
	} else if quietNotice.MatchString(note) {
		severity = core.SeverityLow
	}
	event := p.finding(severity, note, "notice", "message", r.text("msg"), "category", r.text("sub"))
	if p.source == "" && p.dest == "" {
		delete(event.Details, "connection")
	}
	return []*core.SecurityEvent{event}, true
}

// zeekIntel is a match with a list that the owner gave to Zeek.
func zeekIntel(s *sensorState, r record) ([]*core.SecurityEvent, bool) {
	found := r.text("seen.indicator")
	if found == "" {
		return nil, false
	}
	p, _ := zeekPair(r)
	event := p.finding(core.SeverityMedium, "Listed "+strings.ToLower(strings.TrimPrefix(r.text("seen.indicator_type"), "Intel::"))+": "+found, "intel",
		"category", strings.Join(r.list("sources"), ", "), "message", r.text("seen.where"))
	if p.source == "" && p.dest == "" {
		delete(event.Details, "connection")
	}
	return []*core.SecurityEvent{event}, true
}
