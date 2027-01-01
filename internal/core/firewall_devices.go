package core

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// FortiGate and Cisco ASA write connections and sign-ins into one log. The
// connections become a FirewallRecord, the sign-ins go through SignInLog.

const (
	deviceTime = `(?:[A-Z][a-z]{2} +\d+ (?:\d{4} )?\d\d:\d\d:\d\d(?:\.\d+)?(?: [A-Z]{3,5})?|\d{4}-\d\d-\d\dT[\d:.Z+-]{8,30})`
	deviceHead = `^(?:<\d{1,3}>)?(?:\d )?:?(?:` + deviceTime + `:? )?(?:(?:[\w.-]{1,255}|[0-9a-f:.]{3,45}) )?(?:` + deviceTime + `:? )?(?:: ?)?`
	asaName    = `%(?:ASA|FTD)-(?:[a-z]+-)?[0-7]-`
)

var (
	asaLine     = regexp.MustCompile(deviceHead + `(?P<keep>` + asaName + `(\d{6}): )`)
	asaProgram  = regexp.MustCompile(`^` + asaName + `(\d{6})$`)
	fortiLine   = regexp.MustCompile(deviceHead + `(?:- ){0,4}(?P<keep>(?:logver=\S+ )?(?:timestamp=\d+ )?date=\d{4}-\d\d-\d\d time=\d\d:\d\d:\d\d )`)
	asaPackets  = map[string]*regexp.Regexp{}
	asaFlagWord = regexp.MustCompile(`[A-Z]+`)
)

func init() {
	const (
		user = `(?:\([^()]*\))?` // who uses the address, as the firewall knows it
		src  = `(?P<srcif>[^\s:/]+):(?P<src>[0-9a-fA-F.:]+)(?:/(?P<sport>\d+))?` + user
		dst  = `(?P<dstif>[^\s:/]+):(?P<dst>[0-9a-fA-F.:]+)(?:/(?P<dport>\d+))?` + user
		from = `from (?P<src>[0-9a-fA-F.:]+)/(?P<sport>\d+) to (?P<dst>[0-9a-fA-F.:]+)/(?P<dport>\d+)`
	)
	for ids, pattern := range map[string]string{
		"106001":               `^Inbound (?P<proto>TCP) connection (?P<verdict>denied) ` + from + ` flags (?P<flags>[A-Z ]*?) *on interface (?P<srcif>\S+)`,
		"106015":               `^(?P<verdict>Deny) (?P<proto>TCP) \(no connection\) ` + from + ` flags (?P<flags>[A-Z ]*?) *on interface (?P<srcif>\S+)`,
		"106006 106007":        `^(?P<verdict>Deny) inbound (?P<proto>UDP) ` + from + ` `,
		"106010 106014 106023": `^(?P<verdict>Deny) (?:inbound )?(?:protocol )?(?P<proto>\w+) src ` + src + ` dst ` + dst + `(?: |$)`,
		"106100": `^access-list \S+ (?P<verdict>permitted|denied|est-allowed) (?P<proto>\w+) (?P<srcif>[^\s/]+)/(?P<src>[0-9a-fA-F.:]+)\((?P<sport>\d+)\)` + user +
			` -> (?P<dstif>[^\s/]+)/(?P<dst>[0-9a-fA-F.:]+)\((?P<dport>\d+)\)`,
		"302013 302015": `^(?P<verdict>Built) (?P<dir>inbound|outbound) (?P<proto>TCP|UDP) connection \d+ for ` + src + ` \([^()]*\)` + user + ` to ` + dst + ` \(`,
		"710003":        `^(?P<proto>\w+) access (?P<verdict>denied) by ACL from (?P<src>[0-9a-fA-F.:]+)/(?P<sport>\d+) to ` + dst + `(?: |$)`,
	} {
		for _, id := range strings.Fields(ids) {
			asaPackets[id] = regexp.MustCompile(pattern)
		}
	}
}

// readDevice reads a connection. Seen is false for the many other records.
func readDevice(line string) (r FirewallRecord, ok, seen bool) {
	if m := asaLine.FindStringSubmatchIndex(line); m != nil {
		return readASA(line[m[4]:m[5]], line[m[1]:])
	}
	if m := fortiLine.FindStringSubmatchIndex(line); m != nil {
		return readFortiGate(line[m[2]:])
	}
	return r, false, false
}

func readASA(id, text string) (r FirewallRecord, ok, seen bool) {
	// The end of a connection (302014) is not read: it was counted when it began.
	pattern := asaPackets[id]
	if pattern == nil {
		return r, false, false
	}
	m := pattern.FindStringSubmatch(text)
	if m == nil {
		return r, false, true
	}
	field := func(name string) string {
		if i := pattern.SubexpIndex(name); i >= 0 {
			return m[i]
		}
		return ""
	}
	source, sport, sourceSide := field("src"), field("sport"), field("srcif")
	dest, dport := field("dst"), field("dport")
	if field("dir") == "outbound" { // the computer inside began it, and it stands last
		source, sport, sourceSide, dest, dport = dest, dport, field("dstif"), source, sport
	}
	r = FirewallRecord{Firewall: "cisco_asa", Action: "pass", Protocol: protocolName(field("proto")), Interface: sourceSide}
	if strings.HasPrefix(strings.ToLower(field("verdict")), "den") {
		r.Action = "block"
	}
	if r.Direction = "in"; field("dir") == "outbound" {
		r.Direction = "out"
	}
	if r.Protocol == "tcp" && pattern.SubexpIndex("flags") >= 0 {
		r.TCPFlags = cmp.Or(strings.Join(asaFlagWord.FindAllString(field("flags"), -1), ","), "NONE")
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		sport, dport = "", "" // the type and code of a ping
	}
	return r, r.addresses(source, dest) && r.ports(sport, dport), true
}

func protocolName(text string) string {
	text = strings.ToLower(text)
	if name := map[string]string{"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "ipv6-icmp"}[text]; name != "" {
		return name
	}
	return text
}

var fortiField = regexp.MustCompile(`^([A-Za-z0-9_.-]{1,64})=(?:"([^"]*)"|([^\s"]*))(?: +|$)`)

// fortiFields reads key=value and key="value". A name that somebody typed can
// hold a quote and then more fields. Twice means that a field is there twice or
// that the line cannot be read to its end, so nothing in it is certain.
func fortiFields(text string) (fields map[string][]string, twice bool) {
	fields = map[string][]string{}
	for text = strings.TrimSpace(text); text != ""; {
		m := fortiField.FindStringSubmatch(text)
		if m == nil || len(fields) > 300 {
			return fields, true
		}
		twice = twice || fields[m[1]] != nil
		fields[m[1]] = append(fields[m[1]], m[2]+m[3])
		text = text[len(m[0]):]
	}
	return fields, twice
}

func readFortiGate(text string) (r FirewallRecord, ok, seen bool) {
	fields, twice := fortiFields(text)
	first := func(key string) string { return strings.Join(fields[key][:min(1, len(fields[key]))], "") }
	if !slices.Contains(fields["type"], "traffic") {
		return r, false, false
	}
	action := strings.ToLower(first("action"))
	if !twice && (action == "start" || strings.HasSuffix(first("logid"), "000020")) {
		return r, false, false // the same session is written again when it ends
	}
	r = FirewallRecord{Firewall: "fortigate", Protocol: protocolName(first("proto")), Interface: first("srcintf")}
	switch action {
	case "deny", "block", "blocked", "dropped":
		r.Action = "block"
	case "accept", "close", "timeout", "client-rst", "server-rst", "ip-conn", "dns":
		r.Action = "pass"
	}
	sport, dport := first("srcport"), first("dstport")
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		sport, dport = "", ""
	}
	_, err := strconv.ParseUint(first("proto"), 10, 8)
	return r, !twice && err == nil && r.addresses(first("srcip"), first("dstip")) && r.ports(sport, dport), true
}

var fortiFrom = regexp.MustCompile(`^[\w-]+\(([0-9a-fA-F.:]+)\)$`) // ui="ssh(192.0.2.7)"

// fortigate reads sign-ins of administrators, of the VPN and of users at a policy.
func (l *SignInLog) fortigate(_, _, text string) (s LoggedSignIn, ok bool) {
	fields, twice := fortiFields(text)
	is := func(key string, values ...string) bool {
		return slices.ContainsFunc(fields[key], func(v string) bool { return slices.Contains(values, strings.ToLower(v)) })
	}
	first := func(keys ...string) string {
		for _, key := range keys {
			if len(fields[key]) > 0 && fields[key][0] != "" && fields[key][0] != "N/A" {
				return fields[key][0]
			}
		}
		return ""
	}
	if !is("type", "event") {
		return s, false
	}
	refused := false
	switch {
	case is("subtype", "system") && is("action", "login"), is("subtype", "user") && is("action", "authentication"):
		refused, s.Accepted = is("status", "failed", "failure"), is("status", "success")
	case is("subtype", "vpn"):
		refused = is("action", "ssl-login-fail")
		// A tunnel between two offices belongs to nobody.
		s.Accepted = is("action", "tunnel-up") && first("user", "xauthuser") != ""
	}
	if s.Accepted = s.Accepted && !refused; twice || !refused && !s.Accepted {
		return LoggedSignIn{}, refused
	}
	s.User, s.Peer = signInName(first("user", "xauthuser")), signInPeer(first("remip", "srcip"))
	if m := fortiFrom.FindStringSubmatch(first("ui")); m != nil {
		if from := signInPeer(m[1]); s.Peer == "" {
			s.Peer = from
		} else if s.Peer != from {
			s.Peer = "" // old versions write only this one, so the other was typed
		}
	}
	return s, true
}
