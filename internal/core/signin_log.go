package core

import (
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// LoggedSignIn is one sign-in that a server wrote into its log.
type LoggedSignIn struct {
	Service  string // postgresql, mysql, dovecot, postfix, openvpn, vsftpd, proftpd or the kind of firewall
	User     string // empty when the line does not say it for certain
	Peer     string // the same for the address the person came from
	Accepted bool
}

// SignInLog reads the sign-ins of common servers. Whoever tries to sign in
// chooses the name in the line, and it can hold spaces, quotes or a whole false
// record. So a field counts only where the server itself writes it, and when a
// line can be read in two ways it is a sign-in of nobody we know.
//
// From names where a line came from, such as a file or a computer: some servers
// need two lines to tell everything. The zero value is ready.
type SignInLog struct {
	mu    sync.Mutex
	peers map[string]pgPeer
	torn  map[string]int // by from: bytes left in which a name may be a false line
}

type pgPeer struct {
	address string
	at      time.Time
}

const (
	maxSignInLine  = 64 << 10
	maxSignInPeers = 10000
	pgSignInTime   = 2 * time.Minute // PostgreSQL gives up after one
	tornBytes      = 512             // more than the longest name of MariaDB
)

// signInServer is one row of the table: the names under which the program sends
// its lines to syslog, and how a line begins in its own log file.
type signInServer struct {
	service  string
	program  *regexp.Regexp // nil when it sends no name
	own      *regexp.Regexp // pid and keep (still part of the text) are named groups
	patterns []signInPattern
	read     func(l *SignInLog, from, pid, text string) (LoggedSignIn, bool) // in place of patterns
}

type signInPattern struct {
	line     *regexp.Regexp // user and peer are named groups
	accepted bool
	alone    string // the server writes this once; a second one is part of a name
}

const (
	anyPeer  = `\S*\[(?P<peer>[^\]\s]+)\]` // name[address]; a computer name holds no bracket
	vpnProto = `(?:(?:udp|tcp)[46]?(?:-server)?:)?`
)

var signInServers = []signInServer{
	{service: "postgresql", program: regexp.MustCompile(`^postgres(?:ql)?$`), read: (*SignInLog).postgres,
		own: regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? [A-Za-z0-9+:-]{1,10} \[(?P<pid>\d+)\]:? `)},
	{service: "mysql", program: regexp.MustCompile(`^(?:mysqld?|mariadbd?|mysqld_safe)$`), read: (*SignInLog).mysql,
		own: regexp.MustCompile(`^\d{4}-\d\d-\d\d[T ] ?\d\d?:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)? +\d+ (?P<keep>\[(?:Note|Warning|ERROR|System)\] )`)},
	{service: "mysql", program: regexp.MustCompile(`^mysql-server_auditing$`), read: (*SignInLog).mariaAudit,
		own: regexp.MustCompile(`^\d{8} \d\d?:\d\d:\d\d,`)},
	{service: "dovecot", program: regexp.MustCompile(`^dovecot$`),
		own: regexp.MustCompile(`^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (?P<keep>[a-z0-9-]+(?:\([^()]*\))?(?:<[^<>]*>)*: )(?:Info|Warning|Error|Fatal|Panic|Debug): `),
		patterns: []signInPattern{
			{line: regexp.MustCompile(`^[a-z0-9-]+-login: [^<]*\(auth failed, [^<]*: user=<(?P<user>.*)>, (?:method=[^,<>]*, )?rip=(?P<peer>[^,\s]+)`), alone: ", rip="},
			{line: regexp.MustCompile(`^[a-z0-9-]+-login: (?:Login|Logged in): user=<(?P<user>.*)>, (?:method=[^,<>]*, )?rip=(?P<peer>[^,\s]+)`), alone: ", rip=", accepted: true},
		}},
	{service: "postfix", program: regexp.MustCompile(`^postfix[\w-]*/(?:[\w.-]+/)*smtpd$`),
		patterns: []signInPattern{
			{line: regexp.MustCompile(`^warning: ` + anyPeer + `(?::\d+)?: SASL \S* ?authentication failed:.*?(?:, sasl_username=(?P<user>.*))?$`)},
			{line: regexp.MustCompile(`^[0-9A-Za-z]+: client=` + anyPeer + `(?::\d+)?, sasl_method=[^,]*, sasl_username=(?P<user>.*?)(?:, (?:sasl_sender|orig_queue_id|orig_client)=.*)?$`), accepted: true},
		}},
	{service: "openvpn", program: regexp.MustCompile(`^(?:openvpn|ovpn-\S+)$`),
		own: regexp.MustCompile(`^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d|[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4})(?: us=\d+)? (?P<keep>(?:\S+/)?` + vpnProto + `[0-9a-fA-F.:\[\]]*[.:][0-9a-fA-F.:\[\]]+ (?:TLS|VERIFY|PLUGIN|SENT|PUSH|\[))`),
		patterns: []signInPattern{
			{line: regexp.MustCompile(`^(?:\S+/)?` + vpnProto + `(?P<peer>\S+) (?:TLS Auth Error: Auth Username/Password verification failed for peer|VERIFY ERROR: depth=)`)},
			{line: regexp.MustCompile(`^(?:\S+/)?` + vpnProto + `(?P<peer>\S+) \[(?P<user>[^\[\]]*)\] Peer Connection Initiated with \[AF_INET6?\]`), accepted: true},
		}},
	{service: "vsftpd", program: regexp.MustCompile(`^vsftpd$`),
		own: regexp.MustCompile(`^[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4} \[pid \d+\] `),
		patterns: []signInPattern{
			{line: regexp.MustCompile(`^(?:\[(?P<user>.*)\] )?FAIL LOGIN: Client "(?P<peer>[^"]*)"$`), alone: `: Client "`},
			{line: regexp.MustCompile(`^(?:\[(?P<user>.*)\] )?OK LOGIN: Client "(?P<peer>[^"]*)"(?:, anon password ".*")?$`), alone: `: Client "`, accepted: true},
		}},
	{service: "proftpd", program: regexp.MustCompile(`^proftpd$`),
		own: regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} \S+ proftpd\[\d+\]:? `),
		patterns: []signInPattern{
			{line: regexp.MustCompile(`^\S+ \(` + anyPeer + `\)[: -]+USER (?P<user>.*)(?: \(Login failed\): .*|: no such user found from .*)$`)},
			{line: regexp.MustCompile(`^\S+ \(` + anyPeer + `\)[: -]+USER (?P<user>.*): Login successful\.?$`), accepted: true},
		}},
	{service: "cisco_asa", program: asaProgram, own: asaLine, patterns: []signInPattern{
		// Reason, server and "local database" come from the firewall. Its old
		// versions leave the address out.
		{line: regexp.MustCompile(`^%[\w-]+-1130(?:05|15): AAA user authentication Rejected ?: reason = [^:]*: (?:server = \S+|local database) : user = (?P<user>.*?)(?: : user IP = (?P<peer>\S+))?$`), alone: " : user = "},
		{line: regexp.MustCompile(`^%[\w-]+-605004: Login denied from (?P<peer>\S+)/\d+ to \S+ for user "(?P<user>.*)"$`)},
		{line: regexp.MustCompile(`^%[\w-]+-605005: Login permitted from (?P<peer>\S+)/\d+ to \S+ for user "(?P<user>.*)"$`), accepted: true},
		{line: regexp.MustCompile(`^%[\w-]+-(?:722022|716001): Group <[^<>]*> User <(?P<user>.*)> IP <(?P<peer>[^<>]*)> (?:TCP SVC connection established|WebVPN session started)`), alone: "> IP <", accepted: true},
	}},
	{service: "fortigate", own: fortiLine, read: (*SignInLog).fortigate},
}

// Read reads the text that a program sent to syslog. Known means that one of
// these servers wrote it. Then no other reader may look for words in the text.
func (l *SignInLog) Read(from, program, pid, text string) (s LoggedSignIn, ok, known bool) {
	for _, server := range signInServers {
		if server.program == nil || !server.program.MatchString(program) {
			continue
		}
		if server.service == "postgresql" {
			// A long record comes in pieces. Only the first one begins with text of the server.
			head := pgFirstPiece.FindString(text)
			if head == "" {
				return s, false, true
			}
			text = text[len(head):]
		}
		if strings.HasPrefix(program, "%") { // Cisco writes the number of the message as the program
			text = program + ": " + text
		} else if server.own != nil {
			if rest, number, is := server.withoutHead(text); is {
				text = rest
				if number != "" {
					pid = number
				}
			}
		}
		s, ok = l.sign(server, from, pid, text)
		return s, ok, true
	}
	return s, false, false
}

// ReadLine reads a line of a server's own log file, without syslog.
func (l *SignInLog) ReadLine(from, line string) (s LoggedSignIn, ok, known bool) {
	line = strings.TrimRight(line, "\r")
	for _, server := range signInServers {
		if server.own == nil {
			continue
		}
		if text, pid, is := server.withoutHead(line); is {
			s, ok = l.sign(server, from, pid, text)
			return s, ok, true
		}
	}
	return s, false, l.inTorn(from, len(line)) // the rest of a name with a line break in it
}

func (v signInServer) withoutHead(line string) (text, pid string, ok bool) {
	m := v.own.FindStringSubmatchIndex(line[:min(len(line), 1024)])
	if m == nil {
		return "", "", false
	}
	text = line[m[1]:]
	for i, name := range v.own.SubexpNames() {
		switch {
		case m[2*i] < 0:
		case name == "pid":
			pid = line[m[2*i]:m[2*i+1]]
		case name == "keep":
			text = line[m[2*i]:m[2*i+1]] + text
		}
	}
	return text, pid, true
}

func (l *SignInLog) sign(server signInServer, from, pid, text string) (s LoggedSignIn, ok bool) {
	text = strings.TrimRight(text, " \r")
	if len(text) > maxSignInLine {
		return s, false
	}
	if server.read != nil {
		s, ok = server.read(l, from, pid, text)
	} else {
		s, ok = readPatterns(server.patterns, text)
	}
	s.Service = server.service
	return s, ok
}

func readPatterns(patterns []signInPattern, text string) (s LoggedSignIn, ok bool) {
	for _, p := range patterns {
		m := p.line.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		s = LoggedSignIn{Accepted: p.accepted}
		if p.alone != "" && strings.Count(text, p.alone) != 1 {
			return s, true
		}
		for i, name := range p.line.SubexpNames() {
			switch name {
			case "user":
				if s.User = signInName(m[i]); s.User == "(unavailable)" { // Postfix
					s.User = ""
				}
			case "peer":
				s.Peer = signInPeer(m[i])
			}
		}
		return s, true
	}
	return s, false
}

func signInName(name string) string {
	if len(name) > 256 {
		return "" // a part of it could be another person's name
	}
	if strings.Trim(name, "*") == "" {
		return "" // Cisco hides unknown names like this
	}
	return strings.TrimSpace(strings.ToValidUTF8(name, "?"))
}

// signInPeer reads an address, with or without a port. Names of computers come
// from the owner of the address, so they are left out.
func signInPeer(text string) string {
	peer, err := netip.ParseAddr(text)
	if err != nil {
		at, err := netip.ParseAddrPort(text)
		if err != nil {
			return ""
		}
		peer = at.Addr()
	}
	if peer.Zone() != "" || peer.IsUnspecified() {
		return ""
	}
	return peer.Unmap().String()
}

var (
	pgFirstPiece = regexp.MustCompile(`^\[\d+-1\] `)
	pgLevel      = regexp.MustCompile(`(?:^|[^A-Za-z])(LOG|FATAL|ERROR|WARNING|NOTICE|INFO|DEBUG\d?|PANIC|DETAIL|HINT|STATEMENT|CONTEXT|QUERY|LOCATION):  `)
	pgReceived   = regexp.MustCompile(`^connection received: host=(\S+)(?: port=\d+)?$`)
	pgSomeFailed = regexp.MustCompile(`FATAL:  .*(?:authentication failed for user "|rejects connection for host "|no pg_hba\.conf entry for host ")`)
	pgAccepted   = []signInPattern{
		{line: regexp.MustCompile(`^(?:replication )?connection authorized: user=(?P<user>.+?)(?: (?:database|application_name)=.*| (?:SSL|GSS) .*)?$`), accepted: true}}
	pgRefused = []signInPattern{
		{line: regexp.MustCompile(`^[\w" -]{1,40}? authentication failed for user "(?P<user>.*)"$`)},
		{line: regexp.MustCompile(`^(?:pg_hba\.conf rejects connection for|no pg_hba\.conf entry for) host "(?P<peer>[^"]*)", user "(?P<user>.*?)", database "`), alone: `", database "`},
		{line: regexp.MustCompile(`^(?:pg_hba\.conf rejects replication connection for|no pg_hba\.conf entry for replication connection from) host "(?P<peer>[^"]*)", user "(?P<user>.*)"(?:, [A-Za-z ]+)?$`)},
		{line: regexp.MustCompile(`^role "(?P<user>.*)" (?:does not exist|is not permitted to log in)$`)},
	}
)

// postgres joins two lines: a refused sign-in has no address, but the same
// process wrote one when the connection came in (log_connections).
func (l *SignInLog) postgres(from, pid, text string) (s LoggedSignIn, ok bool) {
	levels := pgLevel.FindAllStringSubmatchIndex(text, 2)
	if levels == nil || pid == "" {
		return s, false
	}
	key := from + "\x00" + pid
	level, message := text[levels[0][2]:levels[0][3]], text[levels[0][1]:]
	if len(levels) > 1 {
		// A name, or a statement, holds a second record. Which one is false is not
		// certain, so only the address counts, which comes from another line.
		if ok = pgSomeFailed.MatchString(text); !ok {
			if level != "LOG" {
				return s, false
			}
			s, ok = readPatterns(pgAccepted, message)
		}
		s.User = ""
	} else if level == "LOG" {
		if m := pgReceived.FindStringSubmatch(message); m != nil {
			l.received(key, signInPeer(m[1]))
			return s, false
		}
		s, ok = readPatterns(pgAccepted, message)
	} else if level == "FATAL" {
		s, ok = readPatterns(pgRefused, message)
	}
	if ok {
		if peer := l.takePeer(key); s.Peer == "" {
			s.Peer = peer
		}
	}
	return s, ok
}

func (l *SignInLog) received(key, peer string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if old, there := l.peers[key]; there && old.address != peer && now.Sub(old.at) < pgSignInTime {
		peer = "" // two servers that use one process number, as in containers
	}
	if len(l.peers) >= maxSignInPeers {
		for k, p := range l.peers {
			if now.Sub(p.at) >= pgSignInTime {
				delete(l.peers, k)
			}
		}
		if len(l.peers) >= maxSignInPeers {
			return // a flood; their failures count without an address
		}
	}
	if l.peers == nil {
		l.peers = map[string]pgPeer{}
	}
	l.peers[key] = pgPeer{peer, now}
}

func (l *SignInLog) takePeer(key string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.peers[key]
	delete(l.peers, key)
	if time.Since(p.at) >= pgSignInTime {
		return ""
	}
	return p.address
}

var (
	mysqlHead    = regexp.MustCompile(`^(?:\[(?:Note|Warning|ERROR|System)\] )?(?:\[MY-\d+\] )?(?:\[\w+\] )?`)
	mysqlRefused = []signInPattern{
		{line: regexp.MustCompile(`^Access denied for user '(?P<user>.*)'@'(?P<peer>[^']*)' \(using password: (?:YES|NO)\)$`)},
		{line: regexp.MustCompile(`^Access denied for user '(?P<user>.*)'@'(?P<peer>localhost)'$`)}, // a sign-in by the account of the computer
	}
)

// mysql: a name can hold a line break, and then a whole false line can follow.
// The first part of such a name has no end, which gives it away, unless the name
// brings an end of its own. So nothing is blocked because of such a line (Fill).
func (l *SignInLog) mysql(from, _, text string) (s LoggedSignIn, ok bool) {
	text = text[len(mysqlHead.FindString(text)):]
	torn := l.inTorn(from, len(text))
	if !strings.HasPrefix(text, "Access denied for user '") {
		return s, false
	}
	if s, ok = readPatterns(mysqlRefused, text); !ok {
		l.tear(from)
	}
	if torn || !ok {
		s = LoggedSignIn{}
	}
	return s, true
}

// mariaAudit reads the server_audit plugin of MariaDB:
// computer,user,host,connection,query,operation,database,object,result
// No name is quoted, so one with a comma makes the line longer.
func (l *SignInLog) mariaAudit(from, _, text string) (s LoggedSignIn, ok bool) {
	fields := strings.Split(text, ",")
	torn := l.inTorn(from, len(text))
	if len(fields) < 9 {
		l.tear(from)
	}
	if len(fields) != 9 {
		return s, strings.Contains(text, ",FAILED_CONNECT,")
	}
	if s.Accepted = fields[5] == "CONNECT" && fields[8] == "0"; !s.Accepted && fields[5] != "FAILED_CONNECT" {
		return LoggedSignIn{}, false
	}
	if torn {
		return LoggedSignIn{}, !s.Accepted
	}
	s.User, s.Peer = signInName(fields[1]), signInPeer(fields[2])
	if strings.Contains(s.Peer, ":") {
		s.Peer = "" // version 12 adds the port to an IPv6 address without brackets
	}
	return s, true
}

func (l *SignInLog) tear(from string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.torn == nil || len(l.torn) >= maxSignInPeers {
		l.torn = map[string]int{}
	}
	l.torn[from] = tornBytes
}

func (l *SignInLog) inTorn(from string, read int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	left := l.torn[from]
	if left > read+1 {
		l.torn[from] = left - read - 1
	} else if left > 0 {
		delete(l.torn, from)
	}
	return left > 0
}

// ServerLog is the LogKind of a sign-in at a program with accounts of its own.
// Its "ana" need not be the ana of this computer.
const ServerLog = "server"

// Fill writes the sign-in into an event.
func (s LoggedSignIn) Fill(event *SecurityEvent) {
	event.Type, event.Severity, event.Summary = "auth_failure", SeverityMedium, s.Service+": sign-in refused"
	if s.Accepted {
		event.Type, event.Severity, event.Summary = "auth_success", SeverityInfo, s.Service+": sign-in accepted"
	}
	event.SourceIP = s.Peer
	if s.Service == "mysql" {
		event.ObservationOnly = true // a typed name can look like a whole line about somebody else
	}
	event.Details[LogKind], event.Details["service"] = ServerLog, s.Service
	if s.User != "" {
		event.Details["username"] = s.User
		event.Summary += " user=" + s.User
	}
}
