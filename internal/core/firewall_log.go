package core

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// FirewallRecord is one packet that a firewall wrote down. The source address
// is the one in the packet. Nobody has checked it, and a stranger can send a
// packet with any address, so a record never justifies blocking that address.
type FirewallRecord struct {
	Firewall             string // netfilter, filterlog, fortigate or cisco_asa
	Action               string // block, reject, pass, another word of the firewall, or empty when the log does not say
	SourceIP, DestIP     string
	Protocol             string // lower case
	SourcePort, DestPort int    // 0 when there is none
	TCPFlags             string // such as SYN or SYN,ACK; NONE for TCP without flags; empty when not TCP
	Direction, Interface string
}

// Stopped reports that the firewall says it did not let the packet through.
func (r FirewallRecord) Stopped() bool { return r.Action == "block" || r.Action == "reject" }

var (
	firewallTag = regexp.MustCompile(`^(kernel|ulogd2?|)$`)
	stopWord    = regexp.MustCompile(`(?i)(^|[^a-z])(block(ed)?|drop(ped)?|den(y|ied)|discard(ed)?)([^a-z]|$)`)
	rejectWord  = regexp.MustCompile(`(?i)(^|[^a-z])reject(ed)?([^a-z]|$)`)
	passWord    = regexp.MustCompile(`(?i)(^|[^a-z])(accept(ed)?|allow(ed)?|pass(ed)?|permit(ted)?)([^a-z]|$)`)
	packetStart = regexp.MustCompile(`IN=\S{0,31} OUT=\S{0,31} `)
	plainWord   = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,31}$`)
	// The name of the program comes after the time and the computer, nowhere else.
	kernelTag    = regexp.MustCompile(lineHead + `(\S*[^\s:] )?kernel(\[\d+\])?: `)
	filterlogTag = regexp.MustCompile(lineHead + `(\S*[^\s:] )?filterlog(\[\d+\]:?|:| \S+) `)
	// ulogd writes no name. Then only a prefix may stand between the computer and the packet.
	onlyPrefix = regexp.MustCompile(lineHead + `(\S*[^\s:] )?(\[[^\[\]]{1,60}\] ?|[A-Z][\w -]{0,60}:? ?)?$`)
	ruleNumber = regexp.MustCompile(`^\d{1,9},`)
)

const (
	maxFirewallLine = 4096
	// "Jan  1 03:00:00 ", "2027-01-01T03:00:00Z " or "<134>1 2027-01-01T03:00:00Z ", or no time at all.
	lineHead = `^(?:<\d{1,3}>)?(?:\d )?(?:[A-Z][a-z]{2} +\d+ (?:\d{4} )?[\d:.]{8,15} |\d{4}-\d\d-\S+ )?`
)

// ReadFirewallLog reads a line of iptables, ip6tables, nftables and UFW (the
// kernel writes them all in one form), or of filterlog, the log of pfSense and
// OPNsense, or of Cisco ASA. Program is the name in front of the line, if it is known. Lines of
// any other program are refused: their text may hold what a stranger typed.
func ReadFirewallLog(program, message string) (FirewallRecord, bool) {
	if len(message) > maxFirewallLine {
		return FirewallRecord{}, false
	}
	if program == "filterlog" {
		return readFilterlog(message)
	}
	if m := asaProgram.FindStringSubmatch(program); m != nil {
		r, ok, _ := readASA(m[1], message)
		return r, ok
	}
	if firewallTag.MatchString(program) || stopWord.MatchString(program) || rejectWord.MatchString(program) || passWord.MatchString(program) {
		return readPacketLog(program + " " + message)
	}
	return FirewallRecord{}, false
}

// ReadFirewallLine reads a whole line of a log file, with time and computer in
// front. Seen is false for a line that is no firewall record at all.
func ReadFirewallLine(line string) (r FirewallRecord, ok, seen bool) {
	if len(line) > maxFirewallLine {
		return r, false, false
	}
	packet := packetStart.FindStringIndex(line)
	if at := filterlogTag.FindStringIndex(line); at != nil {
		r, ok = readFilterlog(line[at[1]:])
		return r, ok, true
	} else if at = kernelTag.FindStringIndex(line); at != nil {
		r, ok = readPacketLog(line[at[1]:])
		return r, ok, packet != nil
	} else if packet != nil && onlyPrefix.MatchString(line[:packet[0]]) {
		r, ok = readPacketLog(line)
		return r, ok, true
	} else if ruleNumber.MatchString(line) { // the values alone
		r, ok = readFilterlog(line)
		return r, ok, ok
	}
	return readDevice(line) // or another program's line, whatever its text looks like
}

// readPacketLog reads "[UFW BLOCK] IN=eth0 OUT= MAC=... SRC=... DST=... PROTO=TCP SPT=40000 DPT=22 ... SYN".
func readPacketLog(text string) (FirewallRecord, bool) {
	r := FirewallRecord{Firewall: "netfilter"}
	at := packetStart.FindStringIndex(text)
	if at == nil {
		return r, false
	}
	prefix, packet := text[:at[0]], text[at[0]:]
	// An ICMP error carries the packet that caused it in brackets.
	packet, _, _ = strings.Cut(packet, " [")
	fields, flags := map[string]string{}, []string{}
	for _, word := range strings.Fields(packet) {
		key, value, named := strings.Cut(word, "=")
		_, twice := fields[key]
		switch {
		case twice && slices.Contains([]string{"IN", "OUT", "SRC", "DST", "PROTO", "SPT", "DPT"}, key):
			return r, false // the kernel writes these once
		case named && !twice:
			fields[key] = value
		case slices.Contains(tcpFlagNames, word):
			flags = append(flags, word)
		}
	}
	if !r.addresses(fields["SRC"], fields["DST"]) || !plainWord.MatchString(fields["PROTO"]) {
		return r, false
	}
	r.Protocol = strings.ToLower(fields["PROTO"])
	r.Interface = fields["IN"]
	switch {
	case fields["IN"] == "":
		r.Direction, r.Interface = "out", fields["OUT"]
	case fields["OUT"] == "":
		r.Direction = "in"
	default:
		r.Direction = "forward"
	}
	stops, rejects, passes := stopWord.MatchString(prefix), rejectWord.MatchString(prefix), passWord.MatchString(prefix)
	switch {
	case passes && (stops || rejects): // the prefix says both, so it says nothing
	case stops:
		r.Action = "block"
	case rejects:
		r.Action = "reject"
	case passes:
		r.Action = "pass"
	}
	if r.Protocol == "tcp" {
		if r.TCPFlags = strings.Join(flags, ","); r.TCPFlags == "" {
			r.TCPFlags = "NONE"
		}
	}
	return r, r.ports(fields["SPT"], fields["DPT"])
}

var tcpFlagNames = []string{"SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR"}

// readFilterlog reads the comma separated form:
// rule,sub-rule,anchor,tracker,interface,reason,action,direction,ip-version,...
// IPv4: tos,ecn,ttl,id,offset,flags,protocol-id,protocol,length,source,destination
// IPv6: class,flow-label,hop-limit,protocol,protocol-id,length,source,destination
// TCP and UDP: source port,destination port,data length; TCP also: flags
func readFilterlog(text string) (FirewallRecord, bool) {
	r := FirewallRecord{Firewall: "filterlog"}
	fields := strings.Split(strings.TrimSpace(text), ",")
	if len(fields) < 17 || !plainWord.MatchString(fields[6]) || !plainWord.MatchString(fields[7]) {
		return r, false
	}
	protocol, first := 0, 0
	switch {
	case fields[8] == "4" && len(fields) >= 20:
		protocol, first = 16, 18
	case fields[8] == "6":
		protocol, first = 12, 15
	default:
		return r, false
	}
	if !r.addresses(fields[first], fields[first+1]) || !plainWord.MatchString(fields[protocol]) {
		return r, false
	}
	r.Protocol, r.Action, r.Direction = strings.ToLower(fields[protocol]), strings.ToLower(fields[6]), strings.ToLower(fields[7])
	if plainWord.MatchString(fields[4]) {
		r.Interface = fields[4]
	}
	ports := fields[first+2:]
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		return r, true
	}
	if len(ports) < 2 {
		return r, false
	}
	if r.Protocol == "tcp" && len(ports) >= 4 {
		names := map[rune]string{'S': "SYN", 'A': "ACK", '.': "ACK", 'F': "FIN", 'R': "RST", 'P': "PSH", 'U': "URG", 'E': "ECE", 'C': "CWR", 'W': "CWR"}
		flags := []string{}
		for _, letter := range ports[3] {
			if name := names[letter]; name != "" {
				flags = append(flags, name)
			}
		}
		if r.TCPFlags = strings.Join(flags, ","); r.TCPFlags == "" {
			r.TCPFlags = "NONE"
		}
	}
	return r, r.ports(ports[0], ports[1])
}

func (r *FirewallRecord) addresses(source, dest string) bool {
	from, err := netip.ParseAddr(source)
	to, err2 := netip.ParseAddr(dest)
	if err != nil || err2 != nil || from.Is4() != to.Is4() {
		return false
	}
	r.SourceIP, r.DestIP = from.WithZone("").String(), to.WithZone("").String()
	return true
}

// ports accepts missing ports, but not wrong ones.
func (r *FirewallRecord) ports(source, dest string) bool {
	for _, p := range []struct {
		text string
		to   *int
	}{{source, &r.SourcePort}, {dest, &r.DestPort}} {
		if p.text == "" {
			continue
		}
		n, err := strconv.ParseUint(p.text, 10, 16)
		if err != nil {
			return false
		}
		*p.to = int(n)
	}
	return true
}

// Fill writes the record into an event. Events from a firewall log are always
// observations: see FirewallRecord.
func (r FirewallRecord) Fill(event *SecurityEvent) {
	event.Type = "network_connection"
	event.ObservationOnly = true
	event.SourceIP, event.DestIP = r.SourceIP, r.DestIP
	event.Severity = SeverityInfo
	if r.Stopped() {
		event.Severity = SeverityLow
	}
	for key, value := range map[string]string{"firewall": r.Firewall, "action": r.Action, "protocol": r.Protocol,
		"tcp_flags": r.TCPFlags, "direction": r.Direction, "interface": r.Interface} {
		if value != "" {
			event.Details[key] = value
		}
	}
	if r.DestPort > 0 {
		event.Details["dest_port"] = strconv.Itoa(r.DestPort)
	}
	if r.SourcePort > 0 {
		event.Details["src_port"] = strconv.Itoa(r.SourcePort)
	}
}

// Summary names the packet in one line.
func (r FirewallRecord) Summary() string {
	action := r.Action
	if action == "" {
		action = "logged"
	}
	to := r.DestIP
	if r.DestPort > 0 {
		to = netip.AddrPortFrom(netip.MustParseAddr(r.DestIP), uint16(r.DestPort)).String() // #nosec G115 -- a port that was read as one
	}
	return action + " " + r.Protocol + " " + r.SourceIP + " → " + to
}
