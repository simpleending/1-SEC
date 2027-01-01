package hostcheck

import (
	"errors"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	nftPaths       = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}
	iptablesPaths  = []string{"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"}
	ip6tablesPaths = []string{"/usr/sbin/ip6tables", "/sbin/ip6tables", "/usr/bin/ip6tables"}
	ufwEnabled     = regexp.MustCompile(`(?m)^\s*ENABLED\s*=\s*yes\b`)
)

func linuxFirewall(h *host) outcome {
	if name, _ := h.activeUnit("firewalld"); name != "" {
		return pass("firewalld is active")
	}
	if data, err := h.Read("/etc/ufw/ufw.conf"); err == nil && ufwEnabled.Match(data) {
		if state, _ := h.unit("is-active", "ufw"); state == "active" {
			return pass("ufw is enabled")
		}
	}
	denied, read := "", false
	v4, v6 := single, single
	for _, tool := range []struct {
		name  string
		paths []string
		args  []string
		judge func(out string)
	}{
		{"nft", nftPaths, []string{"list", "ruleset"}, func(out string) { v4, v6 = nftFilters(out, "ip"), nftFilters(out, "ip6") }},
		{"iptables", iptablesPaths, []string{"-S"}, func(out string) { v4 = max(v4, iptablesFilters(out)) }},
		{"ip6tables", ip6tablesPaths, []string{"-S"}, func(out string) { v6 = max(v6, iptablesFilters(out)) }},
	} {
		out, exit, err := h.run(tool.paths, tool.args...)
		switch {
		case errors.Is(err, errNoProgram):
		case err != nil:
			denied = err.Error()
		case exit != 0:
			denied = tool.name + " needs root"
		default:
			read = true
			tool.judge(out)
		}
	}
	const partly = "the rules drop or let in everything from one network card or of one protocol; whether that is meant is not clear"
	switch used, known := usesIPv6(h); {
	case v4 == all && (v6 == all || known && !used):
		return pass("the nftables or iptables rules drop or reject incoming traffic")
	case denied != "":
		return unknown("the firewall rules could not be read: %s", denied)
	case !read:
		return fail("no active firewalld or ufw, and no nft or iptables program")
	case v4 == some:
		return unknown(partly)
	case v4 != all:
		return fail("no rule drops or rejects the incoming traffic that nobody allowed")
	case v6 == some:
		return unknown("for IPv6, " + partly)
	case !known:
		return unknown("the rules cover IPv4 only, and whether this computer has an IPv6 address could not be read")
	}
	return fail("the rules cover IPv4 only, and this computer has an IPv6 address too")
}

// usesIPv6 reports an address that others can reach, not only those of the
// computer itself, of the cable, of containers and of tunnels.
func usesIPv6(h *host) (used, known bool) {
	data, err := h.Read("/proc/net/if_inet6")
	if errors.Is(err, fs.ErrNotExist) {
		return false, true
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) == 6 && f[3] == "00" && !ownCards.MatchString(f[5]) {
			used = true
		}
	}
	return used, err == nil
}

// reach says how much of the incoming traffic something catches.
type reach int

const (
	single reach = iota // one port, one sender, broken packets and the like
	some                // one network card or one protocol
	all
)

// rule is one line of a chain: drop, accept, return or go on in another chain.
type rule struct {
	caught  reach
	verdict string
	to      string
	stays   bool // what goes there does not come back: goto, -g
}

// follow goes through the rules from the given chain. It says how much of the
// incoming traffic they stop and let in, and how much is left after them.
func follow(chains map[string][]rule, name string, limit reach, depth int) (stopped, passed, left reach) {
	if depth > 20 {
		return single, single, all
	}
	rest, returned := all, single // what still goes through this chain, and what went back before its end
	for _, r := range chains[name] {
		caught, after := min(r.caught, limit, rest), single
		switch r.verdict {
		case "drop":
			stopped = max(stopped, caught)
		case "accept":
			passed = max(passed, caught)
		case "return":
			returned = max(returned, min(r.caught, rest))
		default:
			s, p, l := follow(chains, r.to, caught, depth+1)
			if stopped, passed, after = max(stopped, s), max(passed, p), l; r.stays {
				returned, after = max(returned, l), single
			}
		}
		if r.caught == all {
			if rest = min(rest, after); rest == single {
				return stopped, passed, returned
			}
		}
	}
	return stopped, passed, max(returned, rest)
}

// filters judges a chain for incoming traffic together with its policy.
func filters(chains map[string][]rule, name string, drops bool) reach {
	stopped, passed, left := follow(chains, name, all, 0)
	if drops {
		stopped = max(stopped, left)
	} else {
		passed = max(passed, left)
	}
	if stopped == all && passed == some {
		return some
	} else if passed == all {
		return min(stopped, some)
	}
	return stopped
}

// ownCards are the network cards of containers, tunnels and the computer
// itself. What comes in there says nothing about the world outside.
var ownCards = regexp.MustCompile(`^(lo$|docker|br-[0-9a-f]{12}$|virbr|veth|tailscale|wg|tun|tap|zt|lxc|lxdbr|incusbr|podman|cni|cali|flannel)`)

func cards(list []string, not bool) reach {
	own := !slices.ContainsFunc(list, func(c string) bool { return !ownCards.MatchString(c) })
	switch {
	case own && not:
		return all
	case own:
		return single
	}
	return some
}

// protocols: dropping or letting in ping says little, TCP or UDP much.
func protocols(list []string, not bool) reach {
	if not || slices.ContainsFunc(list, func(p string) bool {
		return slices.Contains([]string{"tcp", "udp", "6", "17", "all"}, p)
	}) {
		return some
	}
	return single
}

// states: a visitor nobody knows yet is always new.
func states(list []string, not bool) reach {
	if slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, "new") }) != not {
		return all
	}
	return single
}

// except: everybody but one is nearly all, and one is one.
func except(not bool) reach {
	if not {
		return all
	}
	return single
}

// senders: a rule for every address is one for everybody, and so is one for all
// of the public IPv6 addresses. Half of the addresses are much.
func senders(list []string, not bool) reach {
	most := single
	for _, a := range list {
		p, err := netip.ParsePrefix(a)
		switch {
		case err != nil:
		case p.Bits() == 0 || p.String() == "2000::/3":
			most = all
		case p.Bits() < 5 && !p.Addr().IsMulticast():
			most = max(most, some)
		}
	}
	if not {
		return all - most
	}
	return most
}

// targets: an address of this computer is most of what comes in, and all but
// this address may be nothing. Messages to everybody on the cable are little.
func targets(list []string, not bool) reach {
	if not {
		return some
	}
	if slices.ContainsFunc(list, func(a string) bool { return a == "0.0.0.0/0" || a == "::/0" }) {
		return all
	}
	for _, a := range list {
		if p, err := netip.ParseAddr(strings.Split(a, "/")[0]); err != nil || !p.IsMulticast() && !p.IsLoopback() && p.String() != "255.255.255.255" {
			return some
		}
	}
	return single
}

// ports: a few are little. Programs for calls and files need thousands, and who
// lets in more than those means nearly all of them.
func ports(list []string, not bool) reach {
	count := 0
	for _, part := range list {
		from, to, ranged := strings.Cut(strings.Replace(part, ":", "-", 1), "-")
		if !ranged {
			count++
			continue
		}
		first, _ := strconv.Atoi(from)
		last, err := strconv.Atoi(to)
		if err != nil {
			last = 65535 // "1024:" is open at its end
		}
		count += last - first + 1
	}
	if not || count >= 20000 {
		return some
	}
	return single
}

// nftLines joins a set that spans several lines into the line it began on.
func nftLines(ruleset string) (out []string) {
	open := ""
	for _, line := range strings.Split(ruleset, "\n") {
		if open += line; !strings.HasSuffix(strings.TrimSpace(line), "{") && strings.Count(quoted.ReplaceAllString(open, ""), "{") > strings.Count(quoted.ReplaceAllString(open, ""), "}") {
			open += " "
			continue
		}
		out, open = append(out, open), ""
	}
	return append(out, open)
}

var quoted = regexp.MustCompile(`"[^"]*"`)

const nftValue = ` (!=? )?(\{[^}]*\}|\S+)`

var (
	// Words of a rule that say what it does, and not for which packets.
	nftNoMatch = regexp.MustCompile(`\bcomment "[^"]*"|\bxt match "comment"|\bcounter( name \S+| packets \d+ bytes \d+)?|\blog( (prefix "[^"]*"|level \w+|flags [\w ,]+?|group \d+))*( |$)`)
	nftGo      = regexp.MustCompile(`^(?:jump|goto) (\S+)$`)
	// Conditions that only a few packets meet. What is not known here may let in much.
	nftFew     = regexp.MustCompile(`^(?:icmp|icmpv6|igmp|ct (?:status|mark|helper|direction|label|zone)|(?:meta )?(?:mark|skuid|skgid|cgroup|ipsec|priority|pkttype)|fib|socket|ip (?:protocol|dscp|ttl|length|version|frag-off)|ip6 (?:dscp|hoplimit|length|version)|oif|oifname|udplite|sctp|dccp|esp|ah|gre|vlan|arp|rt|exthdr|hbh|frag|tcp (?:flags|option|length|window))\b`)
	nftEnd     = regexp.MustCompile(`(^| )((?:jump|goto) \S+|drop|reject(?: with .*)?|accept|return)$`)
	nftMap     = regexp.MustCompile(`^(.*?)((?:\w+ )?\w+) vmap \{([^}]*)\}$`)
	nftWords   = regexp.MustCompile(`[^\s{},"]+`)
	nftMatches = []struct {
		found *regexp.Regexp
		reach func(values []string, not bool) reach
	}{
		{regexp.MustCompile(`^(?:meta )?iif(?:name)?` + nftValue), cards},
		{regexp.MustCompile(`^(?:meta (?:l4proto|nfproto)|ip protocol|ip6 nexthdr)` + nftValue), protocols},
		{regexp.MustCompile(`^ct state` + nftValue), states},
		{regexp.MustCompile(`^(?:ip6? saddr|ether saddr)` + nftValue), senders},
		{regexp.MustCompile(`^ip6? daddr` + nftValue), targets},
		{regexp.MustCompile(`^(?:tcp|udp|th) [sd]port` + nftValue), ports},
		{regexp.MustCompile(`^(?:fib daddr type|(?:meta )?pkttype)()( local| host| unicast)(?: |$)`), func([]string, bool) reach { return all }},
		{regexp.MustCompile(`^tcp flags()( syn / fin,syn,rst,ack| & \(fin \| syn \| rst \| ack\) == syn| syn)(?: |$)`), func([]string, bool) reach { return some }},
		{regexp.MustCompile(`^xt match()( \S+)`), func([]string, bool) reach { return some }}, // nft cannot tell what an iptables rule looks for
	}
)

// nftCaught reads the conditions of a rule one after the other. One that it
// does not know stops little, but may let in much.
func nftCaught(when string, lets bool) reach {
	caught := all
next:
	for when = strings.TrimSpace(when); when != ""; when = strings.TrimSpace(when) {
		for _, m := range nftMatches {
			if at := m.found.FindStringSubmatchIndex(when); at != nil {
				caught = min(caught, m.reach(nftWords.FindAllString(when[at[4]:at[5]], -1), at[2] < at[3]))
				when = when[at[1]:]
				continue next
			}
		}
		if lets && !nftFew.MatchString(when) {
			return min(caught, some)
		}
		return single
	}
	return caught
}

// nftFilters reads the output of nft list ruleset: how much of the incoming
// traffic of a family, ip or ip6, the chains on the input hook drop or reject,
// by themselves or through the chains they jump to.
func nftFilters(ruleset, family string) reach {
	table, chain := "", ""
	chains, inputs := map[string][]rule{}, map[string]bool{} // by chain: whether its policy is to drop
	for _, line := range nftLines(ruleset) {
		f := strings.Fields(line)
		switch {
		case len(f) >= 3 && f[0] == "table":
			table = ""
			if f[1] == family || f[1] == "inet" {
				table = f[1] + " " + f[2] + " "
			}
		case table == "":
		case len(f) >= 2 && f[0] == "chain":
			chain = table + f[1]
		case strings.Contains(line, "hook input "):
			inputs[chain] = strings.Contains(line, "policy drop")
		default:
			chains[chain] = append(chains[chain], nftRules(strings.Join(f, " "), table, family)...)
		}
	}
	most := single
	for name, drops := range inputs {
		most = max(most, filters(chains, name, drops))
	}
	return most
}

var nftFamily = regexp.MustCompile(`\bmeta (nfproto ipv[46]|protocol ip6?)\b|\bether type ip6?\b`)

// nftOther matches what makes a rule one for the other family only.
var nftOther = map[string]*regexp.Regexp{
	"ip":  regexp.MustCompile(`\bip6 [a-z]+ |\bnfproto ipv6\b|\b(protocol|type) ip6\b|\bwith icmpv6 |\bicmpv6 `),
	"ip6": regexp.MustCompile(`\bip [a-z]+ |\bnfproto ipv4\b|\b(protocol|type) ip\b|\bwith icmp |\bicmp type `),
}

func nftRules(line, table, family string) (out []rule) {
	line = strings.Join(strings.Fields(nftNoMatch.ReplaceAllString(line, " ")), " ")
	if nftOther[family].MatchString(line) {
		return nil
	}
	add := func(caught reach, verdict string) {
		switch to := nftGo.FindStringSubmatch(verdict); {
		case to != nil:
			out = append(out, rule{caught: caught, to: table + to[1], stays: strings.HasPrefix(verdict, "goto")})
		case verdict == "drop" || strings.HasPrefix(verdict, "reject"):
			out = append(out, rule{caught: caught, verdict: "drop"})
		case verdict == "accept" || verdict == "return":
			out = append(out, rule{caught: caught, verdict: verdict})
		}
	}
	if m := nftMap.FindStringSubmatch(line); m != nil {
		for _, pair := range strings.Split(m[3], ",") {
			if value, verdict, ok := strings.Cut(pair, " : "); ok {
				lets := strings.TrimSpace(verdict) == "accept"
				add(min(nftCaught(m[1], lets), nftCaught(m[2]+" "+strings.TrimSpace(value), lets)), strings.TrimSpace(verdict))
			}
		}
	} else if m := nftEnd.FindStringSubmatchIndex(line); m != nil {
		verdict := line[m[4]:m[5]]
		add(nftCaught(nftFamily.ReplaceAllString(line[:m[0]], ""), verdict == "accept"), verdict)
	}
	return out
}

var iptablesWords = regexp.MustCompile(`"(\\.|[^"\\])*"|\S+`)

// iptablesFilters reads the output of iptables -S in the same way.
func iptablesFilters(rules string) reach {
	chains, drops := map[string][]rule{}, false
	for _, line := range strings.Split(rules, "\n") {
		words := iptablesWords.FindAllString(line, -1)
		if len(words) == 3 && words[0] == "-P" && words[1] == "INPUT" {
			drops = words[2] == "DROP"
		}
		if len(words) < 4 || words[0] != "-A" {
			continue
		}
		r, not := rule{caught: all}, false
		for i := 2; i < len(words); i++ {
			name := words[i]
			if name == "!" {
				not = true
				continue
			}
			from := i + 1
			for i+1 < len(words) && !strings.HasPrefix(words[i+1], "-") && words[i+1] != "!" {
				i++
			}
			values := strings.Split(strings.Join(words[from:i+1], ","), ",")
			if name == "-j" || name == "-g" {
				r.to, r.stays, r.verdict = values[0], name == "-g", map[string]string{"DROP": "drop", "REJECT": "drop", "ACCEPT": "accept", "RETURN": "return"}[values[0]]
				chains[words[1]] = append(chains[words[1]], r)
				break // the rest says how it is rejected or written down
			}
			r.caught = min(r.caught, iptablesCaught(name, values, not))
			not = false
		}
	}
	return filters(chains, "INPUT", drops)
}

func iptablesCaught(name string, values []string, not bool) reach {
	switch name {
	case "-m", "--comment":
		return all
	case "-i":
		return cards([]string{strings.TrimSuffix(values[0], "+")}, not)
	case "-p":
		return protocols(values, not)
	case "--state", "--ctstate":
		return states(values, not)
	case "--syn":
		return except(!not)
	case "--tcp-flags": // these three forms are a new connection
		if !not && values[len(values)-1] == "SYN" && slices.Contains(values, "ACK") && slices.Contains(values, "RST") {
			return all
		}
	case "--dst-type":
		if !not && slices.Contains(values, "LOCAL") {
			return all
		}
	case "-s":
		return senders(values, not)
	case "-d":
		return targets(values, not)
	case "--dport", "--dports", "--sport", "--sports", "--ports":
		return ports(values, not)
	case "--limit", "--hashlimit-upto": // so many that it is no limit for a visitor
		return some
	case "--limit-burst", "--hashlimit-name", "--hashlimit-mode", "--hashlimit-burst":
		return all
	case "--pkt-type":
		if values[0] == "host" || values[0] == "unicast" {
			return all
		}
	case "--src-range", "--match-set", "--mac-source":
		if name != "--match-set" || values[len(values)-1] == "src" {
			return except(not)
		}
	}
	return single
}
