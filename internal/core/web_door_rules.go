package core

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// WebDoorLimit counts the requests of each visitor to one page or folder.
type WebDoorLimit struct {
	Path     string `yaml:"path"`
	Requests int    `yaml:"requests"`
	Per      string `yaml:"per"`          // 10s, 1m, 1h; at most a day
	By       string `yaml:"by,omitempty"` // "address" (default), "header:NAME" or "cookie:NAME" for each signed-in person

	window     time.Duration
	kind, name string // header or cookie and its name; empty for the address
}

// WebDoorDeny refuses a request to one page or folder that fits every line.
type WebDoorDeny struct {
	Path      string   `yaml:"path"`
	Methods   []string `yaml:"methods,omitempty"`
	UserAgent string   `yaml:"user_agent,omitempty"` // a part of it
	Header    string   `yaml:"header,omitempty"`     // "X-Debug", or "X-Debug: a part of its value"

	Countries    []string `yaml:"countries,omitempty"`     // where the visitor comes from
	NotCountries []string `yaml:"not_countries,omitempty"` // every known country except these
	LargerThanKB int64    `yaml:"larger_than_kb,omitempty"`
	OrNoLength   bool     `yaml:"or_no_length,omitempty"` // with larger_than_kb: also a request that does not say how long it is
}

// The door notes how long the body of a request is, as far as it is known, and
// whether it can be longer than that.
const (
	RequestBytes     = "request_bytes"
	RequestBytesMore = "request_bytes_open"
)

// WebDoorCheck asks the browser of a visitor to do a small sum before it opens one
// page or folder.
type WebDoorCheck struct {
	Path  string `yaml:"path"`
	After int    `yaml:"after,omitempty"` // requests that pass without it; 0: none
	Per   string `yaml:"per,omitempty"`   // the time in which they count

	limit *WebDoorLimit
}

// BlockedAddresses is the entry of refuse_addresses for what 1-SEC has blocked.
const BlockedAddresses = "blocked"

// readRules checks refuse_addresses, limits, deny and human_check, and works out
// the times.
func (c *WebDoorConfig) readRules() error {
	if len(c.RefuseAddresses) > 10000 || len(c.Limits) > 50 || len(c.Deny) > 200 || len(c.HumanCheck) > 50 {
		return fmt.Errorf("web_door may hold at most 10000 refuse_addresses, 50 limits, 200 deny and 50 human_check entries")
	}
	for _, entry := range c.RefuseAddresses {
		if entry == BlockedAddresses {
			continue
		}
		if network, err := parseAllowed(entry); err != nil {
			return fmt.Errorf("web_door.refuse_addresses: %w; or write %q for what 1-SEC has blocked", err, BlockedAddresses)
		} else if network.Bits() == 0 {
			return fmt.Errorf("web_door.refuse_addresses: %s would refuse everybody", network)
		}
	}
	c.Limits = slices.Clone(c.Limits)
	for i := range c.Limits {
		l := &c.Limits[i]
		if !doorPath(l.Path) {
			return fmt.Errorf("web_door.limits, entry %d: %s", i+1, doorPathHelp)
		}
		window, ok := doorWindow(l.Per)
		if !ok {
			return fmt.Errorf("web_door.limits, entry %d: per must be a time from 1s to 24h, such as 1m", i+1)
		}
		if l.Requests < 1 {
			return fmt.Errorf("web_door.limits, entry %d: requests must be 1 or more", i+1)
		}
		l.window = window
		if by := strings.TrimSpace(l.By); by != "" && by != "address" {
			kind, name, _ := strings.Cut(by, ":")
			if l.kind, l.name = kind, strings.ToLower(strings.TrimSpace(name)); kind == "cookie" {
				l.name = strings.TrimSpace(name) // letter size counts in the names of cookies
			}
			if kind != "header" && kind != "cookie" || l.name == "" || strings.ContainsAny(l.name, " \t;=,") {
				return fmt.Errorf("web_door.limits, entry %d: by must be address, header:NAME or cookie:NAME", i+1)
			}
		}
	}
	for i, l := range c.Limits {
		// A visitor can write any name into a header, and a new one for each request.
		if l.kind != "" && !slices.ContainsFunc(c.Limits, func(other WebDoorLimit) bool {
			return other.kind == "" && doorCovers(other.Path, strings.TrimSuffix(l.Path, "*"))
		}) {
			return fmt.Errorf("web_door.limits, entry %d counts by %s %s, which a visitor can invent; add a second entry for the same path without by, so that the address is counted too", i+1, l.kind, l.name)
		}
	}
	c.Deny = slices.Clone(c.Deny)
	for i := range c.Deny {
		d := &c.Deny[i]
		if !doorPath(d.Path) {
			return fmt.Errorf("web_door.deny, entry %d: %s", i+1, doorPathHelp)
		}
		if name, _, _ := strings.Cut(d.Header, ":"); d.Header != "" && (strings.TrimSpace(name) == "" || strings.ContainsAny(strings.TrimSpace(name), " \t")) {
			return fmt.Errorf("web_door.deny, entry %d: header must be a name such as X-Debug, or X-Debug: text", i+1)
		}
		if d.Path == "/*" && len(d.Methods) == 0 && d.UserAgent == "" && d.Header == "" && !d.NeedsCountry() && d.LargerThanKB == 0 {
			return fmt.Errorf("web_door.deny, entry %d would refuse every request; add methods, user_agent, header, countries, not_countries or larger_than_kb", i+1)
		}
		if d.LargerThanKB < 0 || d.LargerThanKB > 1<<40 || d.OrNoLength && d.LargerThanKB == 0 {
			return fmt.Errorf("web_door.deny, entry %d: larger_than_kb must be 1 or more, and or_no_length needs it", i+1)
		}
		if len(d.Countries) > 0 && len(d.NotCountries) > 0 {
			return fmt.Errorf("web_door.deny, entry %d: use countries or not_countries, not both", i+1)
		}
		for _, list := range []*[]string{&d.Countries, &d.NotCountries} {
			codes := make([]string, len(*list))
			for at, name := range *list {
				if codes[at] = CountryCode(name); codes[at] == "" {
					return fmt.Errorf("web_door.deny, entry %d: %q is not a country; write a code of two letters such as CH", i+1, PlainText(name, 40))
				}
			}
			*list = codes
		}
		if d.NeedsCountry() && strings.TrimSpace(c.CountryFile) == "" {
			return fmt.Errorf("web_door.deny, entry %d names a country, so web_door.ip_country_file must name the file with the countries of addresses", i+1)
		}
	}
	c.HumanCheck = slices.Clone(c.HumanCheck)
	for i := range c.HumanCheck {
		h := &c.HumanCheck[i]
		if !doorPath(h.Path) {
			return fmt.Errorf("web_door.human_check, entry %d: %s", i+1, doorPathHelp)
		}
		if h.After < 0 || h.After == 0 && h.Per != "" {
			return fmt.Errorf("web_door.human_check, entry %d: after must be 1 or more; leave out after and per to check every visitor", i+1)
		}
		if h.After == 0 {
			continue
		}
		window, ok := doorWindow(h.Per)
		if !ok {
			return fmt.Errorf("web_door.human_check, entry %d: per must be a time from 1s to 24h, such as 1m", i+1)
		}
		h.limit = &WebDoorLimit{Path: h.Path, Requests: h.After, Per: h.Per, window: window}
	}
	return nil
}

func doorWindow(per string) (time.Duration, bool) {
	window, err := time.ParseDuration(per)
	return window, err == nil && window >= time.Second && window <= 24*time.Hour
}

// Limit counts the requests that pass without the check. It is nil when every
// visitor is checked.
func (h WebDoorCheck) Limit() *WebDoorLimit { return h.limit }

// Covers tells whether the check counts on this page.
func (h WebDoorCheck) Covers(rawPath string) bool { return doorCovers(h.Path, rawPath) }

// Window is the time in which the requests count.
func (l WebDoorLimit) Window() time.Duration { return l.window }

// ByAddress tells whether the limit counts addresses and not persons.
func (l WebDoorLimit) ByAddress() bool { return l.kind == "" }

// Person gives what the limit counts by: a value of the request, or the name of
// the place where it should stand. Both are empty for a limit by address.
func (l WebDoorLimit) Person(event *SecurityEvent) (value, place string) {
	if l.kind == "" {
		return "", ""
	}
	wanted := l.name
	if l.kind == "cookie" {
		wanted = "cookie"
	}
	VisitHTTPHeaders(event.Details["headers"], func(key, text string) {
		if key != wanted || value != "" {
			return
		}
		if l.kind == "header" {
			value = strings.TrimSpace(text)
			return
		}
		for pair := range strings.SplitSeq(text, ";") {
			if name, content, _ := strings.Cut(strings.TrimSpace(pair), "="); name == l.name && value == "" {
				value = content
			}
		}
	})
	return value, l.kind + " " + l.name
}

// Covers tells whether a limit counts on this page.
func (l WebDoorLimit) Covers(rawPath string) bool { return doorCovers(l.Path, rawPath) }

// methodHeaders change the method in many programs.
var methodHeaders = []string{"x-http-method-override", "x-http-method", "x-method-override"}

// NeedsCountry tells whether the country of the visitor counts.
func (d WebDoorDeny) NeedsCountry() bool { return len(d.Countries)+len(d.NotCountries) > 0 }

// Fits tells whether the owner refuses this request. country is "" when nobody
// knows it, and then no entry about countries fits.
func (d WebDoorDeny) Fits(event *SecurityEvent, country string) bool {
	if d.NeedsCountry() && (country == "" || len(d.Countries) > 0 && !slices.Contains(d.Countries, country) || slices.Contains(d.NotCountries, country)) {
		return false
	}
	if size, _ := event.Details[RequestBytes].(int64); d.LargerThanKB > 0 && size <= d.LargerThanKB<<10 && (!d.OrNoLength || event.Details[RequestBytesMore] != true) {
		return false
	}
	if !slices.ContainsFunc(PagesOf(event), func(page string) bool { return doorCovers(d.Path, page) }) {
		return false
	}
	methods := []string{DetailText(event, "method")}
	name, part, _ := strings.Cut(d.Header, ":")
	name, part = strings.ToLower(strings.TrimSpace(name)), strings.ToLower(strings.TrimSpace(part))
	there := name == ""
	VisitHTTPHeaders(event.Details["headers"], func(key, value string) {
		if slices.Contains(methodHeaders, key) {
			methods = append(methods, strings.TrimSpace(value))
		}
		there = there || key == name && strings.Contains(strings.ToLower(value), part)
	})
	return there && strings.Contains(strings.ToLower(event.UserAgent), strings.ToLower(d.UserAgent)) &&
		(len(d.Methods) == 0 || slices.ContainsFunc(d.Methods, func(m string) bool {
			return slices.ContainsFunc(methods, func(sent string) bool { return strings.EqualFold(m, sent) })
		}))
}

const doorPathHelp = "path must be one page such as /login, or a folder such as /shop/* or /*"

func doorPath(path string) bool {
	page := strings.TrimSuffix(path, "*")
	plain, ok := PlainWebPath(page)
	return ok && plain == page && !strings.Contains(page, "*") && (page == path || strings.HasSuffix(page, "/"))
}

// doorCovers also takes an address that two programs may read differently: it
// could be any page.
func doorCovers(path, rawPath string) bool {
	page, plain := PlainWebPath(rawPath)
	return !plain || path == "/*" || samePages(strings.TrimSuffix(path, "*"), page)
}

// warnings tells an owner what his settings of the door will not do.
func (c *Config) webDoorWarnings() (out []string) {
	d := c.WebDoor
	if !d.Enabled {
		return nil
	}
	if d.CanRefuse() && c.Enforcement != nil && c.Enforcement.GetDryRun() {
		out = append(out, "web_door is set to refuse requests, but enforcement.dry_run is true: the web door only reports and refuses nothing")
	}
	if d.TimeLimitMS >= 900 {
		out = append(out, "web_door.time_limit_ms is close to the second after which the web servers in the guide stop waiting: then they decide, and not when_unsure")
	}
	if slices.Contains(d.RefuseAddresses, BlockedAddresses) && (c.Enforcement == nil || !c.Enforcement.Enabled) {
		out = append(out, "web_door.refuse_addresses names blocked, but enforcement.enabled is false: 1-SEC blocks nobody, so there is nobody to refuse")
	}
	return out
}

// CanRefuse tells whether the owner switched on anything that refuses requests.
func (c WebDoorConfig) CanRefuse() bool {
	return len(c.Block)+len(c.RefuseAddresses)+len(c.Limits)+len(c.Deny)+len(c.HumanCheck) > 0
}

// Allows tells whether an address stands in global_allow_list.
func (ec *EnforcementConfig) Allows(ip string) bool {
	return ec != nil && addressListed(ec.GlobalAllowList, ip)
}

// AddressSet finds an address among many ranges quickly.
type AddressSet struct {
	networks map[netip.Prefix]bool
	sizes    []int // the lengths that occur, for IPv6 as 1000 and more
}

// ReadAddressSet leaves out what is no address.
func ReadAddressSet(entries []string) *AddressSet {
	s := &AddressSet{networks: make(map[netip.Prefix]bool, len(entries))}
	for _, entry := range entries {
		network, err := parseAllowed(entry)
		if err != nil {
			continue
		}
		s.networks[network] = true
		if size := addressSize(network.Addr(), network.Bits()); !slices.Contains(s.sizes, size) {
			s.sizes = append(s.sizes, size)
		}
	}
	return s
}

func addressSize(a netip.Addr, bits int) int {
	if a.Is6() {
		return bits + 1000
	}
	return bits
}

func (s *AddressSet) Has(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if s == nil || err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc(s.sizes, func(size int) bool {
		bits := size % 1000
		if size != addressSize(a, bits) {
			return false
		}
		network, err := a.Prefix(bits)
		return err == nil && s.networks[network]
	})
}
