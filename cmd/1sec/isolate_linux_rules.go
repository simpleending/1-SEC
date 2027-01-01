package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// toolRunner runs a fixed program of the system without a shell. input is what
// the program reads from its standard input.
type toolRunner func(input, name string, args ...string) (string, error)

// What IPv6 needs to find the next computer and the router, and the messages
// that a packet was too big (ICMPv6 type 2, ICMP type 3).
var (
	neighborIn  = []string{"2", "130", "134", "135", "136"}
	neighborOut = []string{"2", "133", "135", "136", "143"}
)

const (
	nftTable     = "onesec_isolate"
	isolateChain = "1SEC-ISOLATE-"
)

type linuxIsolation struct {
	run     toolRunner
	has     func(tool string) bool
	usesIP6 func() bool
}

func (l linuxIsolation) limits() string {
	return "The Linux kernel ends it, also if 1-SEC is stopped or crashes. A restart of the computer ends it too."
}

func (l linuxIsolation) iptablesReady() error {
	for _, tool := range []string{"iptables", "iptables-restore"} {
		if !l.has(tool) {
			return fmt.Errorf("this needs nft, or iptables with iptables-restore; %s is missing", tool)
		}
	}
	if l.usesIP6() && (!l.has("ip6tables") || !l.has("ip6tables-restore")) {
		return errors.New("this computer uses IPv6, and ip6tables is missing, so a half of the network would stay open")
	}
	return nil
}

func (l linuxIsolation) ready() error {
	if l.has("nft") {
		return nil
	}
	return l.iptablesReady()
}

func (l linuxIsolation) apply(p isolation, now time.Time) error {
	var nftErr error
	if l.has("nft") {
		out, err := l.run(nftRules(p, now), "nft", "-f", "/dev/stdin")
		if err == nil {
			return nil
		}
		nftErr = fmt.Errorf("nft: %w: %s", err, shortLine(out, 300))
	}
	if err := l.iptablesReady(); err != nil {
		return errors.Join(nftErr, err)
	}
	if err := l.removeChains(); err != nil {
		return errors.Join(nftErr, err)
	}
	for _, v4 := range []bool{true, false} {
		tool := "iptables"
		if !v4 {
			if !l.usesIP6() {
				continue
			}
			tool = "ip6tables"
		}
		if out, err := l.run(iptablesRules(p, v4), tool+"-restore", "-w", "--noflush"); err != nil {
			return errors.Join(nftErr, fmt.Errorf("%s-restore: %w: %s", tool, err, shortLine(out, 300)))
		}
	}
	return nil
}

func (l linuxIsolation) present() (bool, error) {
	if l.has("nft") {
		if _, err := l.run("", "nft", "list", "table", "inet", nftTable); err == nil {
			return true, nil
		}
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		if l.has(tool) {
			if jumps, err := l.jumps(tool, "INPUT"); err == nil && len(jumps) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

func (l linuxIsolation) remove() error {
	var problem error
	if l.has("nft") {
		if _, err := l.run("", "nft", "list", "table", "inet", nftTable); err == nil {
			if out, err := l.run("", "nft", "delete", "table", "inet", nftTable); err != nil {
				problem = fmt.Errorf("nft: %w: %s", err, shortLine(out, 300))
			}
		}
	}
	return errors.Join(problem, l.removeChains())
}

var isolateHooks = [][2]string{{"INPUT", "IN"}, {"OUTPUT", "OUT"}, {"FORWARD", "FWD"}}

// jumps lists the rules that lead into our chain, as the words of a command.
func (l linuxIsolation) jumps(tool, hook string) (out [][]string, err error) {
	text, err := l.run("", tool, "-w", "-S", hook)
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(text) {
		words := strings.Fields(line)
		if n := len(words); n > 3 && words[0] == "-A" && words[1] == hook && words[n-2] == "-j" && strings.HasPrefix(words[n-1], isolateChain) {
			out = append(out, words[1:])
		}
	}
	return out, nil
}

// removeChains deletes only rules that lead into our own chains, then the chains.
func (l linuxIsolation) removeChains() (problem error) {
	for _, tool := range []string{"iptables", "ip6tables"} {
		if !l.has(tool) {
			continue
		}
		for _, hook := range isolateHooks {
			chain := isolateChain + hook[1]
			if _, err := l.run("", tool, "-w", "-S", chain); err != nil {
				continue // not there
			}
			jumps, err := l.jumps(tool, hook[0])
			for _, rule := range jumps {
				_, one := l.run("", tool, append([]string{"-w", "-D"}, rule...)...)
				err = errors.Join(err, one)
			}
			if err == nil {
				_, err = l.run("", tool, "-w", "-F", chain)
			}
			if err == nil {
				_, err = l.run("", tool, "-w", "-X", chain)
			}
			if err != nil {
				problem = errors.Join(problem, fmt.Errorf("%s, chain %s: %w", tool, chain, err))
			}
		}
	}
	return problem
}

func joined(ranges []netip.Prefix) string {
	words := make([]string, len(ranges))
	for n, r := range ranges {
		words[n] = r.String()
	}
	return strings.Join(words, ", ")
}

// nftRules is one table, and nft loads it whole or not at all. The entries of
// the set "cut" disappear by themselves at the end, and with them the only rule
// that refuses something.
func nftRules(p isolation, now time.Time) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	v4, v6 := joined(p.of(true)), joined(p.of(false))
	line("add table inet %s", nftTable) // so that the next line never fails
	line("delete table inet %s", nftTable)
	line("table inet %s {", nftTable)
	line("  set cut {\n    type ether_type\n    flags timeout\n    elements = { ip timeout %ds, ip6 timeout %[1]ds }\n  }", p.secondsLeft(now))

	line("  chain in {\n    type filter hook input priority -300; policy accept;\n    iifname \"lo\" accept")
	if v4 != "" {
		line("    ip saddr { %s } accept", v4)
	}
	if v6 != "" {
		line("    ip6 saddr { %s } accept", v6)
	}
	line("    udp sport 67 udp dport 68 accept\n    udp sport 547 udp dport 546 accept")
	line("    icmp type 3 accept\n    icmpv6 type { %s } accept", strings.Join(neighborIn, ", "))
	for _, a := range p.engine {
		line("    %s saddr %s %s sport %d accept", nftFamily(a), a.Addr(), a.protocol(), a.Port())
	}
	line("    meta protocol @cut drop\n  }")

	line("  chain out {\n    type filter hook output priority -300; policy accept;\n    oifname \"lo\" accept")
	if v4 != "" {
		line("    ip daddr { %s } accept", v4)
	}
	if v6 != "" {
		line("    ip6 daddr { %s } accept", v6)
	}
	line("    udp sport 68 udp dport 67 accept\n    udp sport 546 udp dport 547 accept")
	line("    icmpv6 type { %s } accept", strings.Join(neighborOut, ", "))
	for _, a := range p.engine {
		line("    %s daddr %s %s dport %d accept", nftFamily(a), a.Addr(), a.protocol(), a.Port())
	}
	line("    meta protocol @cut drop\n  }")

	line("  chain through {\n    type filter hook forward priority -300; policy accept;") // containers and virtual machines
	if v4 != "" {
		line("    ip saddr { %s } accept\n    ip daddr { %[1]s } accept", v4)
	}
	if v6 != "" {
		line("    ip6 saddr { %s } accept\n    ip6 daddr { %[1]s } accept", v6)
	}
	line("    meta protocol @cut drop\n  }\n}")
	return b.String()
}

func nftFamily(a engineAddress) string {
	if a.Addr().Is4() {
		return "ip"
	}
	return "ip6"
}

// iptablesRules is for a computer without nft. RETURN hands a packet on to the
// user's own rules. After the date the kernel no longer enters the chains.
func iptablesRules(p isolation, v4 bool) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("*filter")
	for _, hook := range isolateHooks {
		line(":%s%s - [0:0]", isolateChain, hook[1])
	}
	in, out, through := isolateChain+"IN", isolateChain+"OUT", isolateChain+"FWD"
	line("-A %s -i lo -j RETURN\n-A %s -o lo -j RETURN", in, out)
	for _, r := range p.of(v4) {
		line("-A %s -s %s -j RETURN\n-A %s -d %[2]s -j RETURN", in, r, out)
		line("-A %s -s %s -j RETURN\n-A %[1]s -d %[2]s -j RETURN", through, r)
	}
	client, server, icmp := 68, 67, "-p icmp --icmp-type"
	allowIn, allowOut := []string{"3"}, []string{}
	if !v4 {
		client, server, icmp = 546, 547, "-p ipv6-icmp --icmpv6-type"
		allowIn, allowOut = neighborIn, neighborOut
	}
	line("-A %s -p udp --sport %d --dport %d -j RETURN\n-A %s -p udp --sport %[3]d --dport %[2]d -j RETURN", in, server, client, out)
	for _, kind := range allowIn {
		line("-A %s %s %s -j RETURN", in, icmp, kind)
	}
	for _, kind := range allowOut {
		line("-A %s %s %s -j RETURN", out, icmp, kind)
	}
	for _, a := range slices.DeleteFunc(slices.Clone(p.engine), func(a engineAddress) bool { return a.Addr().Is4() != v4 }) {
		line("-A %s -s %s -p %s --sport %d -j RETURN\n-A %s -d %[2]s -p %[3]s --dport %[4]d -j RETURN", in, a.Addr(), a.protocol(), a.Port(), out)
	}
	for _, hook := range isolateHooks {
		line("-A %s%s -j DROP", isolateChain, hook[1])
	}
	for _, hook := range isolateHooks { // last, and the whole file counts at once
		line("-I %s 1 -m time --datestop %s -j %s%s", hook[0], p.ends.UTC().Format("2006-01-02T15:04:05"), isolateChain, hook[1])
	}
	line("COMMIT")
	return b.String()
}
