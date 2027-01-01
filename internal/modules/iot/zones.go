package iot

// Zones by address: which part of the network an address belongs to, and the
// traffic between parts that the owner allows or forbids.

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxZones    = 256
	maxNetworks = 4096
	maxFlows    = 1000
)

type zoneMap struct {
	names    map[string]bool
	networks map[netip.Prefix]string
	lengths  []int // longest first, so that the closest network wins
}

// of gives the zone of an address, or "" when no zone has it. An address without
// a zone is unknown. It is never taken for the internet.
func (z *zoneMap) of(address string) string {
	if z == nil {
		return ""
	}
	a, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	a = a.Unmap().WithZone("")
	for _, bits := range z.lengths {
		if p, err := a.Prefix(bits); err == nil {
			if name, ok := z.networks[p]; ok {
				return name
			}
		}
	}
	return ""
}

// flowRule is one entry of allowed_flows or forbidden_flows.
type flowRule struct {
	fromZone, toZone string
	from, to         netip.Prefix // used when the zone is empty
	ports            map[int]bool // empty: all
}

// internet in a rule means every public address that is in none of your zones.
const internet = "internet"

type flowEnd struct{ address, zone string }

func (r flowRule) matches(from, to flowEnd, port int) bool {
	side := func(zone string, network netip.Prefix, e flowEnd) bool {
		if zone == internet && e.zone == "" {
			return onInternet(e.address)
		}
		if zone != "" {
			return zone == e.zone
		}
		a, err := netip.ParseAddr(e.address)
		return err == nil && network.Contains(a.Unmap().WithZone(""))
	}
	return side(r.fromZone, r.from, from) && side(r.toZone, r.to, to) && (len(r.ports) == 0 || r.ports[port])
}

func anyFlow(rules []flowRule, from, to flowEnd, port int) bool {
	return slices.ContainsFunc(rules, func(r flowRule) bool { return r.matches(from, to, port) })
}

// network reads "10.1.0.0/16", or one address.
func network(text string) (netip.Prefix, error) {
	text = strings.TrimSpace(text)
	if a, err := netip.ParseAddr(text); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(text)
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or a range such as 10.1.0.0/16", core.PlainText(text, 60))
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%q has bits after the range; write %s", text, p.Masked())
	}
	return p, nil
}

func loadZones(settings map[string]any) (*zoneMap, error) {
	raw, set := settings["zones"]
	if !set {
		return nil, nil
	}
	entries, ok := raw.(map[string]any)
	if !ok || len(entries) == 0 || len(entries) > maxZones {
		return nil, fmt.Errorf("zones must name 1 to %d zones, each with a list of networks", maxZones)
	}
	z := &zoneMap{names: map[string]bool{}, networks: map[netip.Prefix]string{}}
	lengths := map[int]bool{}
	for _, given := range slices.Sorted(maps.Keys(entries)) {
		name := strings.ToLower(strings.TrimSpace(given))
		if name == "" || len(name) > 64 || name != core.PlainText(name, 64) || z.names[name] {
			return nil, fmt.Errorf("zones: %q is not a usable name, or is there twice", core.PlainText(given, 64))
		}
		z.names[name] = true
		list, ok := entries[given].([]any)
		if !ok || len(list) == 0 {
			return nil, fmt.Errorf("zones.%s must be a list of networks", name)
		}
		for _, item := range list {
			text, _ := item.(string)
			p, err := network(text)
			if err != nil {
				return nil, fmt.Errorf("zones.%s: %w", name, err)
			}
			if other, taken := z.networks[p]; taken {
				return nil, fmt.Errorf("zones: %s is in both %s and %s", p, other, name)
			}
			if z.networks[p] = name; len(z.networks) > maxNetworks {
				return nil, fmt.Errorf("zones has more than %d networks", maxNetworks)
			}
			lengths[p.Bits()] = true
		}
	}
	z.lengths = slices.Sorted(maps.Keys(lengths))
	slices.Reverse(z.lengths)
	return z, nil
}

// wholeNumber reads a count from YAML or JSON.
func wholeNumber(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case float64:
		return int(v), v == math.Trunc(v) && math.Abs(v) < math.MaxInt32
	}
	return 0, false
}

func loadFlows(settings map[string]any, key string, zones *zoneMap) ([]flowRule, error) {
	raw, set := settings[key]
	if !set {
		return nil, nil
	}
	if zones == nil {
		return nil, fmt.Errorf("%s needs zones", key)
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > maxFlows {
		return nil, fmt.Errorf("%s must list 1 to %d entries with from and to", key, maxFlows)
	}
	var rules []flowRule
	for n, item := range list {
		fail := func(why error) ([]flowRule, error) { return nil, fmt.Errorf("%s entry %d: %w", key, n+1, why) }
		entry, ok := item.(map[string]any)
		if !ok {
			return fail(errors.New("must have from and to"))
		}
		var rule flowRule
		for name := range entry {
			if name != "from" && name != "to" && name != "ports" {
				return fail(fmt.Errorf("%q is unknown; use from, to and ports", core.PlainText(name, 40)))
			}
		}
		for _, side := range []struct {
			name    string
			zone    *string
			network *netip.Prefix
		}{{"from", &rule.fromZone, &rule.from}, {"to", &rule.toZone, &rule.to}} {
			text, _ := entry[side.name].(string)
			text = strings.ToLower(strings.TrimSpace(text))
			if zones.names[text] || text == internet {
				*side.zone = text
				continue
			}
			p, err := network(text)
			if err != nil {
				return fail(fmt.Errorf("%s must be one of your zones, internet, an address or a range: %w", side.name, err))
			}
			*side.network = p
		}
		if given, set := entry["ports"]; set {
			ports, ok := given.([]any)
			if !ok || len(ports) == 0 {
				return fail(errors.New("ports must be a list of numbers"))
			}
			rule.ports = map[int]bool{}
			for _, port := range ports {
				number, ok := wholeNumber(port)
				if !ok || number < 1 || number > 65535 {
					return fail(errors.New("ports must be numbers from 1 to 65535"))
				}
				rule.ports[number] = true
			}
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// withZones adds the zones of the two addresses. A zone that the record already
// names stays. Other modules share the event, so a copy is changed.
func (s *Shield) withZones(event *core.SecurityEvent) *core.SecurityEvent {
	if s.zones == nil {
		return event
	}
	add := map[string]string{}
	for key, address := range map[string]string{"src_zone": event.SourceIP, "dst_zone": event.DestIP} {
		if zone := s.zones.of(address); zone != "" && zone != strings.ToLower(strings.TrimSpace(getStringDetail(event, key))) { // the setting wins
			add[key] = zone
		}
	}
	if len(add) == 0 {
		return event
	}
	known := *event
	known.Details = maps.Clone(event.Details)
	if known.Details == nil {
		known.Details = map[string]any{}
	}
	for key, zone := range add {
		known.Details[key] = zone
	}
	known.Details["zones_by_address"] = true
	return &known
}

// tableZone gives the name that the built-in table of forbidden traffic uses.
func tableZone(zone string) string {
	switch zone {
	case "office", "it", "user", "users", "business", "enterprise":
		return "corporate"
	case "ics", "control", "process", "field", "cell", "substation":
		return "ot"
	}
	return zone
}
