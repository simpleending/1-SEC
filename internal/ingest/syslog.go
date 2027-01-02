package ingest

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// SyslogServer listens for syslog messages (RFC 5424 / RFC 3164) over UDP and/or TCP,
// parses them into SecurityEvents, and publishes them to the NATS event bus.
type SyslogServer struct {
	cfg         *core.SyslogConfig
	bus         *core.EventBus
	logger      zerolog.Logger
	ctx         context.Context
	cancel      context.CancelFunc
	udpConn     *net.UDPConn
	tcpLn       net.Listener
	tlsLn       net.Listener
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	bySender    map[string]int
	queue       chan syslogPacket
	queued      atomic.Int64 // bytes waiting in queue
	work        sync.WaitGroup
	notes       rateNotes
	countMu     sync.Mutex
	received    uint64
	senders     map[string]uint64 // at most maxCountedSenders
	signIns     core.SignInLog
	sshTries    collect.SSHTries
}

const maxCountedSenders = 4096 // more than the source watch remembers

func (s *SyslogServer) count(sender string) {
	s.countMu.Lock()
	defer s.countMu.Unlock()
	s.received++
	if _, known := s.senders[sender]; known || len(s.senders) < maxCountedSenders {
		s.senders[sender]++
	}
}

// Readings tells the source watch about all senders together and about each one.
func (s *SyslogServer) Readings() []core.SourceReading {
	s.countMu.Lock()
	defer s.countMu.Unlock()
	out := []core.SourceReading{{Key: core.SyslogSource, Name: "the syslog receiver", Label: "syslog", Path: "syslog", Lines: s.received, ExpectEvery: s.cfg.ExpectEvery, NoLearn: true}}
	for sender, n := range s.senders {
		out = append(out, core.SourceReading{Key: core.SyslogSource + "\x00" + sender, Name: "the syslog sender " + sender, Label: "syslog sender", Path: "syslog:" + sender, Lines: n})
	}
	return out
}

// NewSyslogServer creates a new syslog ingestion server.
func NewSyslogServer(cfg *core.SyslogConfig, bus *core.EventBus, logger zerolog.Logger) *SyslogServer {
	return &SyslogServer{
		cfg:         cfg,
		bus:         bus,
		logger:      logger.With().Str("component", "syslog_ingest").Logger(),
		connections: make(map[net.Conn]struct{}),
		bySender:    make(map[string]int),
		senders:     make(map[string]uint64),
	}
}

// Start begins listening for syslog messages.
func (s *SyslogServer) Start(ctx context.Context) error {
	s.ctx, s.cancel = context.WithCancel(ctx)

	proto := strings.ToLower(s.cfg.Protocol)
	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port)

	if proto == "udp" || proto == "both" {
		if err := s.startUDP(addr); err != nil {
			return fmt.Errorf("starting syslog UDP listener: %w", err)
		}
	}

	if proto == "tcp" || proto == "both" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("starting syslog TCP listener: %w", err)
		}
		s.tcpLn = ln
		s.serveTCP(ln)
	}

	secure, err := s.cfg.TLSConfig()
	if err != nil {
		return fmt.Errorf("starting syslog TLS listener: %w", err)
	}
	if secure != nil {
		ln, err := tls.Listen("tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.TLSPort)), secure)
		if err != nil {
			return fmt.Errorf("starting syslog TLS listener: %w", err)
		}
		s.tlsLn = ln
		s.serveTCP(ln)
	}

	s.logger.Info().Str("addr", addr).Str("protocol", proto).Int("tls_port", s.cfg.TLSPort).Msg("syslog ingestion started")
	return nil
}

// Stop shuts down the syslog server.
func (s *SyslogServer) Stop() error {
	if s.cancel != nil {
		s.cancel()
	}
	if s.udpConn != nil {
		_ = s.udpConn.SetReadDeadline(time.Now()) // wakes the reader, which closes it
	}
	for _, ln := range []net.Listener{s.tcpLn, s.tlsLn} {
		if ln != nil {
			ln.Close()
		}
	}
	s.mu.Lock()
	for conn := range s.connections {
		conn.Close()
	}
	s.mu.Unlock()
	s.work.Wait()
	s.logger.Info().Msg("syslog ingestion stopped")
	return nil
}

func (s *SyslogServer) startUDP(addr string) error {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return fmt.Errorf("resolving UDP address: %w", err)
	}

	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("listening on UDP %s: %w", addr, err)
	}
	s.udpConn = conn

	// Best effort: room for a burst while the reader is busy.
	_ = conn.SetReadBuffer(4 << 20)
	s.queue = make(chan syslogPacket, 8192)
	s.work.Go(s.readUDP)
	s.work.Go(func() {
		for packet := range s.queue {
			s.processMessage(packet.text, packet.sender)
			s.queued.Add(-int64(len(packet.text)))
		}
	})

	s.logger.Info().Str("addr", addr).Msg("syslog UDP listener started")
	return nil
}

// serveTCP takes connections, plain or TLS. Both share the same limits.
func (s *SyslogServer) serveTCP(ln net.Listener) {
	go func() {
		for {
			select {
			case <-s.ctx.Done():
				return
			default:
			}

			conn, err := ln.Accept()
			if err != nil {
				if s.ctx.Err() != nil {
					return
				}
				s.notes.add(s.logger, "TCP accept error", err.Error())
				time.Sleep(100 * time.Millisecond) // for example out of file handles
				continue
			}

			sender := remoteIP(conn.RemoteAddr())
			s.mu.Lock()
			limit := s.cfg.MaxConnections
			if limit <= 0 {
				limit = 128
			}
			// One sender may not keep all others out.
			if s.ctx.Err() != nil || len(s.connections) >= limit || s.bySender[sender] >= max(1, limit/2) {
				s.mu.Unlock()
				conn.Close()
				if s.ctx.Err() == nil {
					s.notes.add(s.logger, "syslog TCP connection refused: too many are open (syslog.max_connections)", sender)
				}
				continue
			}
			s.bySender[sender]++
			s.connections[conn] = struct{}{}
			s.mu.Unlock()
			go s.handleTCPConn(conn)
		}
	}()

	s.logger.Info().Str("addr", ln.Addr().String()).Msg("syslog TCP listener started")
}

func (s *SyslogServer) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	sourceIP := remoteIP(conn.RemoteAddr())
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.connections, conn)
		if s.bySender[sourceIP]--; s.bySender[sourceIP] <= 0 {
			delete(s.bySender, sourceIP)
		}
	}()
	timeout := time.Duration(s.cfg.ReadTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if secure, ok := conn.(*tls.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if err := secure.Handshake(); err != nil {
			if s.ctx.Err() == nil {
				s.notes.add(s.logger, "syslog TLS connection refused", sourceIP+": "+err.Error())
			}
			return
		}
	}
	reader := bufio.NewReaderSize(conn, 16<<10)
	for {
		// Renewed only by a real record. Empty lines cannot hold a connection.
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return
		}
		text, cut, err := readSyslogRecord(reader)
		if s.ctx.Err() != nil {
			return
		}
		if cut {
			s.notes.add(s.logger, "syslog record longer than 64 KiB was cut", sourceIP)
		}
		if text != "" {
			s.processMessage(text, sourceIP)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.logger.Debug().Err(err).Str("remote", sourceIP).Msg("TCP connection read error")
			}
			return
		}
	}
}

// processMessage parses a raw syslog line and publishes it as a SecurityEvent.
func (s *SyslogServer) processMessage(raw string, sourceIP string) {
	s.count(sourceIP)
	event := s.messageEvent(raw, sourceIP)
	if err := s.bus.PublishEvent(event); err != nil {
		s.logger.Error().Err(err).Msg("failed to publish syslog event")
	}
}

func (s *SyslogServer) messageEvent(raw string, sourceIP string) *core.SecurityEvent {
	parsed := parseSyslog(raw)
	if parsed == nil {
		s.logger.Debug().Str("raw", truncate(raw, 200)).Msg("unparseable syslog message, forwarding as raw event")
		parsed = &syslogMessage{
			Severity: 6, // informational
			Facility: 1, // user
			Message:  raw,
		}
	}
	return s.parsedEvent(parsed, raw, sourceIP)
}

func (s *SyslogServer) parsedEvent(parsed *syslogMessage, raw, sourceIP string) *core.SecurityEvent {
	severity := syslogSeverityToCore(parsed.Severity)

	event := core.NewSecurityEvent("syslog", classifySyslogEvent(parsed), severity, parsed.Message)
	event.Source = "syslog"
	// Raw network syslog is observable evidence, not a grant to act on a host.
	// A loopback sender identifies a relay at most, not the reported activity.
	event.ObservationOnly = true
	event.SourceIP = sourceIP
	event.Details["syslog_transport_ip"] = sourceIP
	event.Details["syslog_facility"] = parsed.Facility
	event.Details["syslog_severity"] = parsed.Severity
	event.Details["syslog_hostname"] = parsed.Hostname
	event.Details["syslog_app"] = parsed.AppName
	event.Details["syslog_pid"] = parsed.ProcID
	event.Details["syslog_msg_id"] = parsed.MsgID
	event.RawData = []byte(raw)

	if parsed.Timestamp != nil {
		event.Details["syslog_sender_time"] = parsed.Timestamp.UTC().Format(time.RFC3339)
		// A sender in another zone, or with a clock that runs ahead, would move the
		// event out of every time window. Its arrival is the better time then.
		off := parsed.Timestamp.Sub(event.Timestamp)
		if off < 5*time.Minute && (!parsed.NoZone || off > -10*time.Minute) {
			event.Timestamp = *parsed.Timestamp
		}
	}

	if record, ok, damaged := firewallRecord(parsed, raw); ok {
		// The sender passes the record on. It is neither end of the connection.
		record.Fill(event)
		event.Summary = record.Summary()
		return event
	} else if damaged {
		event.Type, event.Severity, event.SourceIP = "syslog_event", core.SeverityInfo, ""
		return event
	}

	if _, fromPAM := core.ReadPAMAuth(parsed.AppName, parsed.Message); !fromPAM {
		if signIn, ok, known := s.signIn(parsed, raw, sourceIP); ok {
			signIn.Fill(event)
			if signIn.Peer != "" {
				event.Details["syslog_reported_ip"] = signIn.Peer
			}
			return event
		} else if known {
			event.Type = "syslog_event" // names in it come from strangers, so nobody looks for words
			return event
		}
	}

	if pid := strings.Trim(parsed.ProcID, "-"); pid != "" && core.IsSSHLogProgram(parsed.AppName) &&
		s.sshTries.Told(sourceIP+"\x00"+parsed.Hostname+"\x00"+pid, parsed.Message) {
		event.Type = "syslog_event" // the refusal before it has told of this try
	}

	// Extract structured fields (username, source IP, process info) from message
	enrichEventFromSyslog(event, parsed)
	return event
}

// signIn reads a line of a database, mail server or another program with its
// own accounts. Known means that it comes from such a program.
func (s *SyslogServer) signIn(msg *syslogMessage, raw, sender string) (signIn core.LoggedSignIn, ok, known bool) {
	from := sender + "\x00" + msg.Hostname + "\x00" + msg.AppName
	// A log shipper sends the lines of the server's own file, perhaps with a name beside them.
	signIn, ok, known = s.signIns.ReadLine(from, barePriRe.ReplaceAllString(strings.TrimSpace(raw), ""))
	if ok || msg.AppName == "" {
		return signIn, ok, known
	}
	signIn, ok, program := s.signIns.Read(from, msg.AppName, strings.Trim(msg.ProcID, "-"), msg.Message)
	return signIn, ok, known || program
}

// firewallRecord reads the line of a packet filter. Damaged means that such a
// program wrote it but it names no packet, so nobody can be named either.
func firewallRecord(msg *syslogMessage, raw string) (record core.FirewallRecord, ok, damaged bool) {
	if msg.AppName != "" {
		if record, ok = core.ReadFirewallLog(msg.AppName, msg.Message); ok {
			return record, true, false
		}
	}
	// Some devices leave out their own name, or the name of the program.
	record, ok, damaged = core.ReadFirewallLine(barePriRe.ReplaceAllString(strings.TrimSpace(raw), ""))
	return record, ok, damaged || msg.AppName == "filterlog" || msg.AppName == "kernel" && strings.Contains(msg.Message, " OUT=")
}

// syslogMessage represents a parsed syslog message.
type syslogMessage struct {
	Facility  int
	Severity  int
	Timestamp *time.Time
	Hostname  string
	AppName   string
	ProcID    string
	MsgID     string
	Message   string
	NoZone    bool // the time stamp does not say which zone it is in
}

// RFC 5424 header: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID
var rfc5424Re = regexp.MustCompile(`^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*`)

// RFC 3164 header: <PRI>TIMESTAMP HOSTNAME
var rfc3164Re = regexp.MustCompile(`^<(\d{1,3})>([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+`)

// Bare priority: <PRI>
var barePriRe = regexp.MustCompile(`^<(\d{1,3})>`)

const maxSyslogHeader = 2048

func parseSyslog(raw string) *syslogMessage {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	head := raw[:min(len(raw), maxSyslogHeader)]

	// Try RFC 5424 first
	if m := rfc5424Re.FindStringSubmatch(head); m != nil {
		pri, _ := strconv.Atoi(m[1])
		msg := &syslogMessage{
			Facility: pri / 8,
			Severity: pri % 8,
			Hostname: m[4],
			AppName:  m[5],
			ProcID:   m[6],
			MsgID:    m[7],
			Message:  rfc5424MessageBody(raw[len(m[0]):]),
		}
		if t, err := time.Parse(time.RFC3339, m[3]); err == nil {
			msg.Timestamp = &t
		}
		return msg
	}

	// Try RFC 3164
	if m := rfc3164Re.FindStringSubmatch(head); m != nil {
		pri, _ := strconv.Atoi(m[1])
		msg := &syslogMessage{
			Facility:  pri / 8,
			Severity:  pri % 8,
			Hostname:  m[3],
			Message:   raw[len(m[0]):],
			Timestamp: bsdTime(m[2], time.Now()),
			NoZone:    true,
		}
		// Extract app name from message if present (e.g., "sshd[1234]: message")
		if idx := strings.Index(msg.Message, ":"); idx > 0 {
			appPart := msg.Message[:idx]
			if pidIdx := strings.Index(appPart, "["); pidIdx > 0 {
				msg.AppName = appPart[:pidIdx]
				msg.ProcID = strings.Trim(appPart[pidIdx:], "[]")
			} else {
				msg.AppName = appPart
			}
			msg.Message = strings.TrimSpace(msg.Message[idx+1:])
		}
		return msg
	}

	// Try bare priority
	if m := barePriRe.FindStringSubmatch(head); m != nil && len(raw) > len(m[0]) {
		pri, _ := strconv.Atoi(m[1])
		return &syslogMessage{
			Facility: pri / 8,
			Severity: pri % 8,
			Message:  raw[len(m[0]):],
		}
	}

	return nil
}

// bsdTime reads "Dec 31 23:59:58". It has no year and no zone: local time is
// what the format means, and a date far ahead belongs to last year.
func bsdTime(stamp string, now time.Time) *time.Time {
	stamp = strings.Join(strings.Fields(stamp), " ")
	for _, year := range []int{now.Year(), now.Year() - 1} {
		t, err := time.ParseInLocation("2006 Jan 2 15:04:05", fmt.Sprint(year, " ", stamp), now.Location())
		if err == nil && t.Before(now.Add(24*time.Hour)) {
			return &t
		}
	}
	return nil
}

// Separate RFC5424 STRUCTURED-DATA from MSG before format-specific log parsing.
// Keep legacy messages without this field and malformed data observable.
func rfc5424MessageBody(tail string) string {
	if tail == "-" {
		return ""
	}
	if strings.HasPrefix(tail, "- ") {
		return strings.TrimPrefix(tail[2:], "\xef\xbb\xbf")
	}
	if !strings.HasPrefix(tail, "[") {
		return strings.TrimPrefix(tail, "\xef\xbb\xbf")
	}
	i := 0
	for i < len(tail) && tail[i] == '[' {
		i++
		closed := false
		for i < len(tail) {
			if tail[i] == '\\' {
				if i+1 >= len(tail) {
					return tail
				}
				i += 2
			} else if tail[i] == ']' {
				i++
				closed = true
				break
			} else {
				i++
			}
		}
		if !closed {
			return tail
		}
	}
	if i == len(tail) {
		return ""
	}
	if tail[i] != ' ' {
		return tail
	}
	return strings.TrimPrefix(tail[i+1:], "\xef\xbb\xbf")
}

// syslogSeverityToCore maps syslog severity (0=emergency..7=debug) to core.Severity.
func syslogSeverityToCore(syslogSev int) core.Severity {
	switch {
	case syslogSev <= 1: // emergency, alert
		return core.SeverityCritical
	case syslogSev <= 3: // critical, error
		return core.SeverityHigh
	case syslogSev <= 4: // warning
		return core.SeverityMedium
	case syslogSev <= 5: // notice
		return core.SeverityLow
	default: // info, debug
		return core.SeverityInfo
	}
}

// classifySyslogEvent determines the event type from syslog content for routing.
// Returns event types that match what downstream modules actually handle, so events
// are properly processed by the auth, network, and runtime modules.
var (
	authFailureRe = regexp.MustCompile(`(?i)(failed\s+password|authentication\s+failure|invalid\s+user|failed\s+login|access\s+denied|bad\s+password|account\s+locked|user\s+\S+\s+(?:from\s+\S+\s+)?not\s+allowed\s+because)`)
	authSuccessRe = regexp.MustCompile(`(?i)(accepted\s+password|accepted\s+publickey|session\s+opened|successful\s+login|logged\s+in)`)
	authSessionRe = regexp.MustCompile(`(?i)(session\s+closed|session\s+expired|session\s+timeout)`)
	sudoRe        = regexp.MustCompile(`(?i)(sudo:.*COMMAND|su:|privilege|setuid|capability)`)
	firewallRe    = regexp.MustCompile(`(?i)(iptables|firewall|nftables|ufw|denied|blocked|drop|reject|connection\s+refused)`)
	kernelRe      = regexp.MustCompile(`(?i)(kernel|oom|segfault|panic|oops|bug:|call\s+trace)`)
	fileChangeRe  = regexp.MustCompile(`(?i)(file\s+changed|integrity|modified|created|deleted|inotify|auditd.*write|auditd.*unlink)`)
	processRe     = regexp.MustCompile(`(?i)(exec|process|command|started|spawned|fork)`)
	authGenericRe = regexp.MustCompile(`(?i)(sshd|login|auth|pam)`)

	// Extended classifiers for richer event routing
	dnsRe         = regexp.MustCompile(`(?i)(named|dnsmasq|unbound|bind|query|NXDOMAIN|SERVFAIL)`)
	dhcpRe        = regexp.MustCompile(`(?i)(dhcpd|dhclient|DHCPACK|DHCPREQUEST|DHCPDISCOVER)`)
	cronRe        = regexp.MustCompile(`(?i)(cron|CRON|anacron)`)
	mfaRe         = regexp.MustCompile(`(?i)(mfa|2fa|two.factor|otp|totp|yubikey|duo)`)
	pfSenseRe     = regexp.MustCompile(`(?i)(filterlog|pf:)`)
	nginxAccessRe = regexp.MustCompile(`(?i)(\d+\.\d+\.\d+\.\d+\s+-\s+-\s+\[|"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+)`)
)

// syslogUsernameRe extracts usernames from common syslog auth messages.
var syslogUsernameRe = regexp.MustCompile(`(?i)(?:for(?:\s+invalid)?\s+user\s+|user[=:\s]+|acct="?)(\S+?)(?:"|'|\s|$)`)

// syslogSrcIPRe extracts source IPs from syslog messages (e.g., "from 1.2.3.4 port 22").
var syslogSrcIPRe = regexp.MustCompile(`(?:from|src|SRC=|source[=:\s])[\s=]*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)

// syslogDstIPRe extracts destination IPs from syslog messages.
var syslogDstIPRe = regexp.MustCompile(`(?:to|dst|DST=|dest[=:\s])[\s=]*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)

// syslogPortRe extracts port numbers from syslog messages. The name says whose
// port it is; "port" alone does not.
var (
	syslogPortRe    = regexp.MustCompile(`port[=:\s]*(\d{1,5})\b`)
	syslogSrcPortRe = regexp.MustCompile(`(?i)\b(?:spt|sport|src_?port)[=:\s]+(\d{1,5})\b`)
	syslogDstPortRe = regexp.MustCompile(`(?i)\b(?:dpt|dport|dst_?port)[=:\s]+(\d{1,5})\b`)
)

// syslogProtoRe extracts protocol from syslog messages.
var syslogProtoRe = regexp.MustCompile(`(?:PROTO=|protocol[=:\s]*)(\w+)`)

// nginxFieldsRe extracts HTTP method, path, status, and size from nginx-style access logs.
var nginxFieldsRe = regexp.MustCompile(`"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\S+"\s+(\d{3})\s+(\d+)`)

// searchable is the part of a message that is searched for keywords and fields.
// The full text stays in the event for the detectors.
func searchable(msg *syslogMessage) string {
	const head, tail = 3 << 10, 1 << 10
	text := msg.AppName + " " + msg.Message
	if len(text) > head+tail {
		text = text[:head] + "\n" + text[len(text)-tail:]
	}
	return text
}

func classifySyslogEvent(msg *syslogMessage) string {
	if msg.AppName == "smbd_audit" {
		return "syslog_event" // it holds file names, and those can say anything
	}
	combined := searchable(msg)
	if pam, ok := core.ReadPAMAuth(msg.AppName, msg.Message); ok && pam.Echo {
		return "syslog_event" // the program writes its own record of the same sign-in
	}
	if body, ok := core.SSHLogMessage(msg.Message); core.IsSSHLogProgram(msg.AppName) && core.SSHGoodbye(msg.Message) || ok && core.SSHGoodbye(body) {
		return "syslog_event" // the try itself has its own record
	}

	// Auth sub-classification — produce types the auth module handles
	if authFailureRe.MatchString(combined) {
		return "auth_failure"
	}
	if authSuccessRe.MatchString(combined) {
		return "auth_success"
	}
	if authSessionRe.MatchString(combined) {
		return "session_activity"
	}
	if mfaRe.MatchString(combined) {
		return "mfa_attempt"
	}
	if sudoRe.MatchString(combined) {
		return "privilege_change"
	}

	// Network/firewall events — produce types the network module handles
	if pfSenseRe.MatchString(combined) {
		return "network_connection"
	}
	if firewallRe.MatchString(combined) {
		return "network_connection"
	}
	if dnsRe.MatchString(combined) {
		return "dns_query"
	}

	// HTTP access logs — produce types the injection/API modules handle
	if nginxAccessRe.MatchString(combined) {
		return "http_request"
	}

	// Kernel/system events — produce types the runtime module handles
	if kernelRe.MatchString(combined) {
		return "process_exec"
	}
	if fileChangeRe.MatchString(combined) {
		return "file_change"
	}
	if cronRe.MatchString(combined) {
		return "scheduled_task"
	}
	if processRe.MatchString(combined) {
		return "process_exec"
	}

	// Generic auth (sshd, pam, etc.) that didn't match a specific sub-type
	if authGenericRe.MatchString(combined) {
		return "auth_attempt"
	}

	// Classify by syslog facility
	switch msg.Facility {
	case 4, 10: // auth, authpriv
		return "auth_attempt"
	case 0: // kern
		return "process_exec"
	default:
		return "syslog_event"
	}
}

// enrichEventFromSyslog extracts structured fields (username, source IP, dest IP,
// ports, protocol, HTTP fields) from syslog message content and populates the
// event's Details map so downstream modules can process the event properly.
func enrichEventFromSyslog(event *core.SecurityEvent, msg *syslogMessage) {
	combined := searchable(msg)

	// Extract username
	if m := syslogUsernameRe.FindStringSubmatch(combined); m != nil {
		event.Details["username"] = m[1]
	}

	// Extract source IP from message body (overrides UDP/TCP source if present)
	reportedIP := ""
	sshRecord := core.IsSSHLogProgram(msg.AppName)
	program, message := msg.AppName, msg.Message
	if body, ok := core.SSHLogMessage(message); ok {
		program, message, sshRecord = "sshd", body, true
	}
	sshRecord = sshRecord || core.IsSSHAuthMessage(message)
	if pam, ok := core.ReadPAMAuth(program, message); ok {
		sshRecord, reportedIP = true, pam.Peer
		if delete(event.Details, "username"); pam.User != "" {
			event.Details["username"] = pam.User
		}
	} else if sshRecord {
		reportedIP, _ = core.SSHAuthPeer(message)
		if core.IsSSHAuthMessage(message) {
			if delete(event.Details, "username"); core.SSHAuthUser(message) != "" {
				event.Details["username"] = core.SSHAuthUser(message)
			}
		}
	} else if m := syslogSrcIPRe.FindStringSubmatch(combined); m != nil && net.ParseIP(m[1]) != nil {
		reportedIP = m[1]
	}
	if reportedIP != "" {
		event.Details["syslog_reported_ip"] = reportedIP
		// The sender only passes the message on. It stays in syslog_transport_ip.
		// A sender can write any address, so nothing is ever blocked for syslog:
		// see ObservationOnly in messageEvent.
		event.SourceIP = reportedIP
	} else if sshRecord {
		// Without a readable peer, nobody is named. The sender is not the attacker.
		event.SourceIP = ""
	}

	// Extract destination IP
	if m := syslogDstIPRe.FindStringSubmatch(combined); m != nil {
		event.DestIP = m[1]
	}

	// Extract port numbers
	named := false
	for key, re := range map[string]*regexp.Regexp{"src_port": syslogSrcPortRe, "dest_port": syslogDstPortRe} {
		if m := re.FindStringSubmatch(combined); m != nil {
			event.Details[key], named = m[1], true
		}
	}
	if ports := syslogPortRe.FindAllStringSubmatch(combined, -1); len(ports) > 0 && !named {
		if sshRecord { // "from 192.0.2.7 port 40000", after the name that somebody typed
			event.Details["src_port"] = ports[len(ports)-1][1]
		} else {
			event.Details["dest_port"] = ports[0][1]
			if len(ports) > 1 {
				event.Details["src_port"] = ports[1][1]
			}
		}
	}

	// Extract protocol
	if m := syslogProtoRe.FindStringSubmatch(combined); m != nil {
		event.Details["protocol"] = m[1]
	}

	// Extract HTTP fields from nginx/apache-style access logs
	if m := nginxFieldsRe.FindStringSubmatch(combined); m != nil {
		event.Details["method"] = m[1]
		event.Details["path"] = m[2]
		event.Details["status_code"] = m[3]
		event.Details["response_size"] = m[4]
	}

	// Extract process/command info for runtime module
	if msg.AppName != "" {
		event.Details["process_name"] = msg.AppName
	}
	if msg.ProcID != "" {
		event.Details["pid"] = msg.ProcID
	}

	// Extract command line from sudo messages
	if sudoRe.MatchString(combined) {
		if idx := strings.Index(combined, "COMMAND="); idx >= 0 {
			event.Details["command_line"] = strings.TrimSpace(combined[idx+8:])
		}
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxLen], "") + "..."
}
