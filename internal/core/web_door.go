package core

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"time"
)

// WebDoorConfig is the door for web servers: nginx, Caddy, Traefik or Envoy ask
// it before they pass a request on.
type WebDoorConfig struct {
	Enabled        bool           `yaml:"enabled"`
	Listen         string         `yaml:"listen,omitempty"`          // default 127.0.0.1:1790
	TrustedProxies []string       `yaml:"trusted_proxies,omitempty"` // who may ask, and whose word about the visitor counts
	WhenUnsure     string         `yaml:"when_unsure,omitempty"`     // allow (default) or refuse
	TimeLimitMS    int            `yaml:"time_limit_ms,omitempty"`   // default 100
	Block          []WebDoorBlock `yaml:"block,omitempty"`           // empty: the door only reports

	RefuseAddresses []string       `yaml:"refuse_addresses,omitempty"` // "blocked", and own addresses and ranges
	Limits          []WebDoorLimit `yaml:"limits,omitempty"`
	Deny            []WebDoorDeny  `yaml:"deny,omitempty"`
	HumanCheck      []WebDoorCheck `yaml:"human_check,omitempty"`
	CountryFile     string         `yaml:"ip_country_file,omitempty"` // for countries in deny
}

// WebDoorBlock refuses what the named rules or groups find below one path.
type WebDoorBlock struct {
	Path  string   `yaml:"path"`
	Rules []string `yaml:"rules"`
}

// WebFinding is one reason to refuse a request.
type WebFinding struct {
	Rule     string   `json:"rule"`
	Group    string   `json:"group,omitempty"`
	Severity Severity `json:"severity"`
	Field    string   `json:"field,omitempty"`
	Note     string   `json:"note,omitempty"` // why, where the event does not show it
}

// WebJudge is a module that can judge a request before it reaches the
// application. It raises no alert and remembers nothing.
type WebJudge interface {
	// JudgeWeb reports each thing at once, the address line first, because the
	// door may have to answer before the end. It gives true when it could not
	// read everything.
	JudgeWeb(event *SecurityEvent, found func(WebFinding)) (partly bool)
	// WebRules lists the names of rules and groups that it can find.
	WebRules() []string
}

const (
	// WebDoorSource is the source of the events that the door writes.
	WebDoorSource = "web-door"
	// WebDoorMark is the field that says what the door answered: refused,
	// reported, or late when it found the reason only after the answer.
	WebDoorMark = "web_door"
	// WebDoorFound holds what the door found. Secrets and very long fields are
	// gone from the event, so the modules cannot always find it again.
	WebDoorFound = "web_door_found"
)

// DoorFindings gives what the door found in a request, or nothing for an event
// that is not from the door.
func DoorFindings(event *SecurityEvent) (found []WebFinding) {
	if DetailText(event, WebDoorMark) != "" {
		if text, err := json.Marshal(event.Details[WebDoorFound]); err == nil {
			_ = json.Unmarshal(text, &found)
		}
	}
	return found
}

// WithDefaults checks the settings and fills in what is missing.
func (c WebDoorConfig) WithDefaults() (WebDoorConfig, error) {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:1790"
	}
	if _, port, err := net.SplitHostPort(c.Listen); err != nil || port == "" {
		return c, fmt.Errorf("web_door.listen must be an address with a port such as 127.0.0.1:1790")
	}
	if len(c.TrustedProxies) == 0 {
		c.TrustedProxies = []string{"127.0.0.1", "::1"}
	}
	if _, err := ReadTrustedProxies(c.TrustedProxies); err != nil {
		return c, fmt.Errorf("web_door: %w", err)
	}
	if c.WhenUnsure == "" {
		c.WhenUnsure = "allow"
	}
	if c.WhenUnsure != "allow" && c.WhenUnsure != "refuse" {
		return c, fmt.Errorf("web_door.when_unsure must be allow or refuse")
	}
	if c.TimeLimitMS == 0 {
		c.TimeLimitMS = 100
	}
	if c.TimeLimitMS < 5 || c.TimeLimitMS > 5000 {
		return c, fmt.Errorf("web_door.time_limit_ms must be between 5 and 5000")
	}
	if len(c.Block) > 200 {
		return c, fmt.Errorf("web_door.block may hold at most 200 entries")
	}
	for i, b := range c.Block {
		if !doorPath(b.Path) {
			return c, fmt.Errorf("web_door.block, entry %d: %s", i+1, doorPathHelp)
		}
		if len(b.Rules) == 0 {
			return c, fmt.Errorf("web_door.block, entry %d: rules is missing, for example [sqli, cmdi] or [all]", i+1)
		}
	}
	err := c.readRules()
	return c, err
}

// ReadCountries reads the file with the countries of addresses. It is nil when no
// entry of deny asks for a country.
func (c WebDoorConfig) ReadCountries() (*AddressCountries, error) {
	if !slices.ContainsFunc(c.Deny, WebDoorDeny.NeedsCountry) {
		return nil, nil
	}
	places, err := ReadAddressCountries(c.CountryFile)
	if err != nil {
		return nil, fmt.Errorf("web_door: %w", err)
	}
	return places, nil
}

// Limit is the time in which the door must answer.
func (c WebDoorConfig) Limit() time.Duration { return time.Duration(c.TimeLimitMS) * time.Millisecond }

// Guards tells whether the owner blocks anything on this page. An address that
// two programs may read differently could be any page.
func (c WebDoorConfig) Guards(rawPath string) bool { return len(c.blocksOn(rawPath)) > 0 }

func (c WebDoorConfig) blocksOn(rawPath string) (blocks []WebDoorBlock) {
	for _, b := range c.Block {
		if doorCovers(b.Path, rawPath) {
			blocks = append(blocks, b)
		}
	}
	return blocks
}

// Refuses tells whether the owner switched on blocking for one of the findings
// on this page. A group or "all" counts from HIGH on. A MEDIUM finding has
// harmless readings, so it is refused only when its own name stands there.
func (c WebDoorConfig) Refuses(rawPath string, found []WebFinding) bool {
	for _, b := range c.blocksOn(rawPath) {
		for _, f := range found {
			if f.Severity >= SeverityMedium && slices.Contains(b.Rules, f.Rule) ||
				f.Severity >= SeverityHigh && (slices.Contains(b.Rules, "all") || f.Group != "" && slices.Contains(b.Rules, f.Group)) {
				return true
			}
		}
	}
	return false
}

// Judges picks the running modules that can judge a request, and checks that the
// names under block exist in them.
func (c WebDoorConfig) Judges(running []Module) ([]WebJudge, error) {
	var judges []WebJudge
	known := []string{"all"}
	for _, m := range running {
		if judge, ok := m.(WebJudge); ok {
			judges = append(judges, judge)
			known = append(known, judge.WebRules()...)
		}
	}
	if len(judges) == 0 {
		return nil, fmt.Errorf("web_door needs the module injection_shield or api_fortress")
	}
	for i, b := range c.Block {
		for _, rule := range b.Rules {
			if !slices.Contains(known, rule) {
				return nil, fmt.Errorf("web_door.block, entry %d: the running modules have no rule or group %q", i+1, PlainText(rule, 60))
			}
		}
	}
	return judges, nil
}
