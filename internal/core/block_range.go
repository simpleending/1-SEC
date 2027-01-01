package core

// Blocking a whole IPv4 range. One wrong address cuts off one computer, but a
// wrong range can cut off this computer, its router or the person who repairs
// it, so a range passes more checks than an address.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	widestRangeByHand   = 16
	widestRangeByPolicy = 24
	rangeAttackers      = 5 // how many blocked addresses widen a block, by default
	fewestAttackers     = 3
	rangeLeftAlone      = 24 * time.Hour      // after a person ended the block of a range
	longestRangeBlock   = 30 * 24 * time.Hour // by hand; addresses change their owner
	shortestHandBlock   = time.Minute
)

// IPv4BlockRangeConfig lets block_ip cover a range after attacks from several
// addresses in it. It is off without the setting.
type IPv4BlockRangeConfig struct {
	Prefix       int `yaml:"prefix"`                  // 24 to 30
	MinAddresses int `yaml:"min_addresses,omitempty"` // blocked addresses in the range; default 5
}

func (c *IPv4BlockRangeConfig) read() (prefix, attackers int, err error) {
	if c == nil {
		return 0, 0, nil
	}
	if c.Prefix < widestRangeByPolicy || c.Prefix > 30 {
		return 0, 0, errors.New("enforcement.ipv4_block_range.prefix must be from 24 (256 addresses) to 30 (4 addresses)")
	}
	size := 1 << (32 - c.Prefix)
	attackers = c.MinAddresses
	if attackers == 0 {
		attackers = min(rangeAttackers, size)
	}
	if attackers < fewestAttackers || attackers > size {
		return 0, 0, fmt.Errorf("enforcement.ipv4_block_range.min_addresses must be from %d to %d for a /%d", fewestAttackers, size, c.Prefix)
	}
	return c.Prefix, attackers, nil
}

// neverInRange are this network, loopback, link-local, and multicast with
// everything above it, which includes broadcast.
var neverInRange = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3")}

var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10") // used inside providers and some VPNs

func insideAddress(a netip.Addr) bool { return a.IsPrivate() || sharedAddresses.Contains(a) }

// keptReachable lists who must stay able to reach this computer besides the allow lists.
func (c *Config) keptReachable() []string {
	out := slices.Concat(c.ManagementAccess.AllowedSources, c.WebDoor.TrustedProxies)
	for _, source := range c.Collectors.Sources {
		out = append(out, source.TrustedProxies...)
	}
	if c.Enforcement != nil && c.Enforcement.Isolate != nil {
		out = append(out, c.Enforcement.Isolate.Management...)
	}
	return out
}

// rangeProblem says why a range must not be blocked, or returns nil.
func (p blockPolicy) rangeProblem(r netip.Prefix, widest int) error {
	networks, routers := hostNetwork.networks(time.Now())
	return p.rangeProblemAt(r, widest, networks, routers)
}

func (p blockPolicy) rangeProblemAt(r netip.Prefix, widest int, networks []netip.Prefix, routers []netip.Addr) error {
	switch {
	case !r.IsValid() || !r.Addr().Is4():
		return errors.New("only IPv4 ranges can be blocked; for IPv6 see enforcement.ipv6_block_prefix")
	case r != r.Masked():
		return fmt.Errorf("%s does not start at the first address of the range; write %s", r, r.Masked())
	case r.Bits() < widest:
		return fmt.Errorf("%s is too wide; the widest range is a /%d", r, widest)
	}
	for _, never := range neverInRange {
		if never.Overlaps(r) {
			return fmt.Errorf("%s is part of %s, which every computer needs", r, never)
		}
	}
	if len(networks) == 0 {
		return errors.New("the addresses of this computer are not known, so blocking a range is not safe")
	}
	for _, own := range networks {
		switch {
		case r.Contains(own.Addr()):
			return fmt.Errorf("%s holds %s, an address of this computer", r, own.Addr())
		case !own.Overlaps(r):
		case insideAddress(own.Addr()):
			return fmt.Errorf("%s is part of the network of this computer (%s)", r, own.Masked())
		case len(routers) == 0: // the router is somewhere in that network
			return fmt.Errorf("%s is part of the network of this computer (%s), and its router is not known", r, own.Masked())
		}
		if sharedAddresses.Contains(own.Addr()) && sharedAddresses.Overlaps(r) { // a VPN gives each computer an address alone
			return fmt.Errorf("%s is part of %s, which a network of this computer uses", r, sharedAddresses)
		}
	}
	for _, router := range routers {
		if r.Contains(router) {
			return fmt.Errorf("%s holds %s, the router of this computer", r, router)
		}
	}
	for _, list := range []struct {
		entries []string
		name    string
	}{{p.allowed, "an allow list"}, {p.protected, "the management addresses or trusted proxies in the settings"}} {
		for _, entry := range list.entries {
			if kept, err := parseAllowed(entry); err == nil && kept.Overlaps(r) {
				return fmt.Errorf("%s holds %s from %s", r, entry, list.name)
			}
		}
	}
	return nil
}

// widened gives the range to block instead of one more address in it, or ip
// itself. Each address that counts was blocked for its own alert and is blocked now.
func (p blockPolicy) widened(ip string, ledger *blockLedger) (target string, attackers int) {
	addr, err := netip.ParseAddr(ip)
	if p.prefix4 == 0 || err != nil || !addr.Is4() || insideAddress(addr) {
		return ip, 0
	}
	r := netip.PrefixFrom(addr, p.prefix4).Masked()
	attackers = ledger.blockedIn(r, addr) + 1
	if attackers < p.attackers || ledger.leftAlone(r.String()) || p.rangeProblem(r, widestRangeByPolicy) != nil {
		return ip, 0
	}
	return r.String(), attackers
}

// validBlockRange accepts only what rangeProblem can have let through.
func validBlockRange(target string) bool {
	r, err := netip.ParsePrefix(target)
	return err == nil && r.Addr().Is4() && r == r.Masked() && r.String() == target && r.Bits() >= widestRangeByHand && r.Bits() < 32 &&
		!slices.ContainsFunc(neverInRange, r.Overlaps)
}

// HandBlock is the answer to a person who blocked an address or a range.
type HandBlock struct {
	Target    string    `json:"target"`
	Addresses int       `json:"addresses,omitempty"` // in a range
	Ends      time.Time `json:"ends"`
	DryRun    bool      `json:"dry_run,omitempty"`
	Effect    string    `json:"effect,omitempty"`
	Details   string    `json:"details,omitempty"`
}

// ErrBlockRefused means that the block was not tried, because it is wrong or not safe.
var ErrBlockRefused = errors.New("not blocked")

// BlockByHand blocks what a person names. It refuses everything that an
// automatic block refuses. from is where the person is, if it is known.
func (re *ResponseEngine) BlockByHand(word, duration, who string, from netip.Addr) (HandBlock, error) {
	refuse := func(err error) (HandBlock, error) { return HandBlock{}, fmt.Errorf("%w: %w", ErrBlockRefused, err) }
	if re == nil || re.blocks == nil || re.cfg.Enforcement == nil || !re.cfg.Enforcement.Enabled {
		return refuse(errors.New("enforcement is off in the settings"))
	}
	policy := re.blocks.policy
	target, size, err := policy.handTarget(word)
	if err != nil {
		return refuse(err)
	}
	if blocked, err := parseAllowed(target); err != nil || from.IsValid() && blocked.Contains(from.Unmap().WithZone("")) {
		return refuse(fmt.Errorf("this request comes from %s, which %s would block", from, target))
	}
	length := time.Hour
	if duration != "" {
		if length, _, err = parseDays(duration); err != nil {
			return refuse(fmt.Errorf("duration %w", err))
		}
	}
	if length < shortestHandBlock || size > 0 && length > longestRangeBlock {
		return refuse(errors.New("the duration must be at least 1m, and at most 30d for a range"))
	}
	done := HandBlock{Target: target, Addresses: size, Ends: time.Now().Add(length).UTC()}
	alert := &Alert{ID: "by-hand-" + uuid.NewString(), Timestamp: time.Now().UTC(), Module: "operator", Severity: SeverityInfo}
	rule := ResponseRule{Action: ActionBlockIP}
	if re.cfg.Enforcement.GetDryRun() {
		done.DryRun = true
		re.recordAction(alert, rule, target, ActionStatusDryRun, "dry run, asked by "+PlainText(who, 100), 0, nil)
		return done, nil
	}
	if err := re.responseContext().Err(); err != nil {
		return HandBlock{}, err
	}
	start, receipt := time.Now(), new(actionReceipt)
	ctx := context.WithValue(re.responseContext(), blockEffectKey{}, &receipt.effect)
	done.Details, err = re.blocks.place(ctx, target, length, true, 0, re.logger)
	status := ActionStatusSuccess
	if err != nil {
		status = ActionStatusFailed
	}
	details := strings.TrimSpace(done.Details + " (by hand, " + PlainText(who, 100) + ")")
	re.recordAction(alert, rule, target, status, details, time.Since(start).Milliseconds(), err, receipt)
	if err != nil {
		return HandBlock{}, err
	}
	done.Effect = receipt.effect
	if ends, ok := re.blocks.ledger.ends(target); ok { // an earlier block can last longer
		done.Ends = ends.UTC()
	}
	return done, nil
}

// handTarget reads an address or an IPv4 range and checks it. size is the
// number of addresses in a range, and 0 for one address.
func (p blockPolicy) handTarget(word string) (target string, size int, err error) {
	word = strings.TrimSpace(word)
	if r, parseErr := netip.ParsePrefix(word); parseErr == nil && !r.IsSingleIP() {
		if err := p.rangeProblem(r, widestRangeByHand); err != nil {
			return "", 0, err
		}
		return r.String(), 1 << (32 - r.Bits()), nil
	} else if parseErr == nil {
		word = r.Addr().String()
	}
	ip, err := targetAddress(word)
	if err != nil {
		return "", 0, err
	}
	if allowListTouches(slices.Concat(p.allowed, p.protected), ip) {
		return "", 0, fmt.Errorf("%s is in an allow list, or a management address or trusted proxy in the settings", ip)
	}
	return p.target(ip), 0, nil
}

// UnblockRange ends the block of exactly this range. Addresses in it that were
// blocked on their own stay blocked until their time is over.
func (re *ResponseEngine) UnblockRange(r netip.Prefix) (string, error) {
	target := r.Masked().String()
	blocked, _ := re.blocks.ledger.list(time.Time{})
	if !slices.Contains(blocked, target) {
		return "", ErrNotBlocked
	}
	if err := re.blocks.release(target, re.logger); err != nil {
		return target, err
	}
	re.logger.Info().Str("target", target).Msg("an operator ended a block")
	return target, nil
}
