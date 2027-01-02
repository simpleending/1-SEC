package core

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RepeatBlocksConfig makes each further block of one address longer.
type RepeatBlocksConfig struct {
	Factor      int    `yaml:"factor"`                 // 0 or 1: every block lasts the same
	MaxDuration string `yaml:"max_duration,omitempty"` // no block grows beyond this; default 7d
	Remember    string `yaml:"remember,omitempty"`     // after this time without a block, start again; default 30d
}

// BlockListConfig offers the blocked addresses to other firewalls.
type BlockListConfig struct {
	Enabled bool `yaml:"enabled"`
}

const (
	defaultLongestBlock  = 7 * 24 * time.Hour
	defaultBlockMemory   = 30 * 24 * time.Hour
	longestBlockDuration = 10 * 365 * 24 * time.Hour
	rememberedBlocks     = 5000
)

// parseDays reads a duration, and also whole days such as "7d". A time above
// the limit is cut, and the second result says so.
func parseDays(word string) (time.Duration, bool, error) {
	d, err := time.ParseDuration(word)
	if count, ok := strings.CutSuffix(word, "d"); ok {
		var days int
		if days, err = strconv.Atoi(count); err == nil {
			d = time.Duration(min(days, 3651)) * 24 * time.Hour
		}
	}
	if err != nil || d <= 0 {
		return 0, false, fmt.Errorf("%q is not a time such as 30m, 1h or 7d (at most 3650d)", word)
	}
	return min(d, longestBlockDuration), d > longestBlockDuration, nil
}

// blockPolicy is what applies to every block of this engine.
type blockPolicy struct {
	factor   int
	longest  time.Duration
	remember time.Duration
	prefix6  int      // 64 blocks the whole IPv6 network of an address
	allowed  []string // never part of a wider block

	prefix4   int      // 0: never block an IPv4 range without a person
	attackers int      // so many blocked addresses widen a block to prefix4
	protected []string // also never part of a range: see keptReachable
}

func (ec *EnforcementConfig) blockPolicy() (p blockPolicy, err error) {
	p = blockPolicy{factor: 1, longest: defaultLongestBlock, remember: defaultBlockMemory, prefix6: 128}
	if ec == nil {
		return p, nil
	}
	if r := ec.RepeatBlocks; r != nil {
		if r.Factor < 0 || r.Factor > 100 {
			err = errors.Join(err, errors.New("enforcement.repeat_blocks.factor must be from 0 to 100"))
		}
		p.factor = max(1, r.Factor)
		for name, set := range map[string]struct {
			word string
			to   *time.Duration
		}{"max_duration": {r.MaxDuration, &p.longest}, "remember": {r.Remember, &p.remember}} {
			if set.word == "" {
				continue
			}
			d, long, wrong := parseDays(set.word)
			if long {
				wrong = fmt.Errorf("%q is more than 3650 days", set.word)
			}
			if wrong != nil {
				err = errors.Join(err, fmt.Errorf("enforcement.repeat_blocks.%s: %w", name, wrong))
				continue
			}
			*set.to = d
		}
	}
	switch ec.IPv6BlockPrefix {
	case 0, 128:
	case 64:
		p.prefix6 = 64
	default:
		err = errors.Join(err, errors.New("enforcement.ipv6_block_prefix must be 128 (one address) or 64 (its network)"))
	}
	prefix4, attackers, wrong := ec.IPv4BlockRange.read()
	p.prefix4, p.attackers, err = prefix4, attackers, errors.Join(err, wrong)
	p.allowed = slices.Clone(ec.GlobalAllowList)
	for _, policy := range ec.Policies {
		p.allowed = append(p.allowed, policy.AllowList...)
	}
	return p, err
}

// length is the time of a block after this many earlier ones.
func (p blockPolicy) length(base time.Duration, earlier int) time.Duration {
	d := base
	for range earlier {
		if p.factor <= 1 || d >= p.longest {
			break
		}
		if d > math.MaxInt64/time.Duration(p.factor) {
			d = p.longest
			break
		}
		d *= time.Duration(p.factor)
	}
	return max(base, min(d, p.longest))
}

// target widens an IPv6 address to its network. A provider gives a customer at
// least a /64, so one computer there can change its address at will. The single
// address stays the target when the network holds something that is never blocked.
func (p blockPolicy) target(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if p.prefix6 != 64 || err != nil || !addr.Is6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return ip
	}
	network := netip.PrefixFrom(addr, 64).Masked()
	own, routers := hostNetwork.read(time.Now())
	if slices.ContainsFunc(slices.Concat(own, routers), network.Contains) {
		return ip
	}
	for _, entry := range slices.Concat(p.allowed, p.protected) {
		if allowed, err := parseAllowed(entry); err == nil && allowed.Overlaps(network) {
			return ip
		}
	}
	return network.String()
}

// validBlockTarget accepts what an earlier run can have blocked.
func validBlockTarget(ip string) bool {
	if validBlockRange(ip) {
		return true
	}
	if address, ok := strings.CutSuffix(ip, "/64"); ok {
		addr, err := netip.ParseAddr(address)
		return err == nil && addr.Is6() && !addr.Is4In6() && addr.Zone() == "" && validateIPAddress(addr.Next().String()) == nil
	}
	return validateIPAddress(ip) == nil
}

// ErrBlockListUnknown means that the list could not be read. It must not be
// mistaken for an empty list, or another firewall would let everybody in.
var ErrBlockListUnknown = errors.New("the blocked addresses are not known")

// BlockedAddresses returns every address and network that is blocked now,
// without those that the allow list covers.
func (re *ResponseEngine) BlockedAddresses() ([]string, error) {
	if re == nil || re.blocks == nil || re.blocks.ledger == nil {
		return nil, ErrBlockListUnknown
	}
	blocked, ok := re.blocks.ledger.list(time.Now())
	if !ok {
		return nil, ErrBlockListUnknown
	}
	if re.cfg.Enforcement != nil {
		blocked = slices.DeleteFunc(blocked, func(ip string) bool { return allowListTouches(re.cfg.Enforcement.GlobalAllowList, ip) })
	}
	return blocked, nil
}

// ErrNotBlocked means that this engine holds no block of an address.
var ErrNotBlocked = errors.New("this engine does not block the address now")

// Unblock ends the blocks of an address and of its network.
func (re *ResponseEngine) Unblock(addr netip.Addr) (string, error) {
	blocked, _ := re.blocks.ledger.list(time.Time{})
	ended := ""
	for _, target := range blocked {
		if network, err := parseAllowed(target); err != nil || !network.Contains(addr.Unmap()) {
			continue
		}
		if err := re.blocks.release(target, re.logger); err != nil {
			return target, err
		}
		re.logger.Info().Str("target", target).Msg("an operator ended a block")
		ended = target
	}
	if ended == "" {
		return "", ErrNotBlocked
	}
	return ended, nil
}

func allowListTouches(list []string, target string) bool {
	blocked, err := parseAllowed(target)
	return err != nil || slices.ContainsFunc(list, func(entry string) bool {
		allowed, err := parseAllowed(entry)
		return err == nil && allowed.Overlaps(blocked)
	})
}
