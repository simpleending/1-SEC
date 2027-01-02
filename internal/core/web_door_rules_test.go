package core

import (
	"strings"
	"testing"
	"time"
)

func TestWebDoorRulesAreChecked(t *testing.T) {
	limit := func(path string, n int, per string) WebDoorConfig {
		return WebDoorConfig{Limits: []WebDoorLimit{{Path: path, Requests: n, Per: per}}}
	}
	for want, c := range map[string]WebDoorConfig{
		"":                  {RefuseAddresses: []string{"blocked", "203.0.113.7", "2001:db8::/32"}, Limits: []WebDoorLimit{{Path: "/login", Requests: 20, Per: "1m"}}, Deny: []WebDoorDeny{{Path: "/internal/*"}, {Path: "/*", Methods: []string{"TRACE"}}, {Path: "/*", Header: "X-A: b"}}, HumanCheck: []WebDoorCheck{{Path: "/login"}, {Path: "/shop/*", After: 30, Per: "1m"}}},
		"is not an address": {RefuseAddresses: []string{"block"}}, "everybody": {RefuseAddresses: []string{"0.0.0.0/0"}},
		"path must": limit("login", 1, "1m"), "per must": limit("/", 1, "1"), "from 1s": limit("/", 1, "48h"), "requests must": limit("/", 0, "1m"),
		"deny, entry 1: path": {Deny: []WebDoorDeny{{Path: "/a*"}}}, "every request": {Deny: []WebDoorDeny{{Path: "/*"}}}, "header must": {Deny: []WebDoorDeny{{Path: "/", Header: ": b"}}},
		"human_check, entry 1: path": {HumanCheck: []WebDoorCheck{{Path: "login"}}}, "after must": {HumanCheck: []WebDoorCheck{{Path: "/", Per: "1m"}}}, "human_check, entry 1: per": {HumanCheck: []WebDoorCheck{{Path: "/", After: 3}}},
	} {
		got, err := c.WithDefaults()
		if want == "" {
			if err != nil || got.Limits[0].Window() != time.Minute || got.HumanCheck[0].Limit() != nil || got.HumanCheck[1].Limit().Window() != time.Minute || !got.CanRefuse() {
				t.Errorf("%v %+v", err, got)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	cfg := DefaultConfig()
	cfg.WebDoor = WebDoorConfig{Enabled: true, TimeLimitMS: 1000, RefuseAddresses: []string{"blocked"}}
	cfg.Enforcement = &EnforcementConfig{DryRun: true}
	if got := strings.Join(cfg.webDoorWarnings(), "\n"); strings.Count(got, "\n") != 2 || !strings.Contains(got, "time_limit_ms") || !strings.Contains(got, "dry_run") || !strings.Contains(got, "nobody") {
		t.Errorf("%s", got)
	}
	cfg.WebDoor, cfg.Enforcement = WebDoorConfig{Enabled: true, TimeLimitMS: 500, RefuseAddresses: []string{"203.0.113.7"}}, &EnforcementConfig{}
	if got := cfg.webDoorWarnings(); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestAddressSet(t *testing.T) {
	s := ReadAddressSet([]string{"blocked", "203.0.113.7", "198.51.100.0/24", "2001:db8:1:2::/64", "::ffff:192.0.2.1"})
	for ip, want := range map[string]bool{"203.0.113.7": true, "203.0.113.8": false, "198.51.100.9": true, "::ffff:198.51.100.9": true, "2001:db8:1:2::5": true, "2001:db8:1:3::5": false, "192.0.2.1": true, "": false, "x": false} {
		if s.Has(ip) != want {
			t.Errorf("%s: %v", ip, !want)
		}
	}
	if (*AddressSet)(nil).Has("203.0.113.7") {
		t.Error("no list")
	}
}

func TestWebDoorRulesForPersonsPlacesAndSizes(t *testing.T) {
	address := WebDoorLimit{Path: "/shop/*", Requests: 300, Per: "1m"}
	for want, c := range map[string]WebDoorConfig{
		"": {CountryFile: "x.csv", Limits: []WebDoorLimit{address, {Path: "/shop/a", Requests: 9, Per: "1m", By: "cookie:Sid"}, {Path: "/shop/*", Requests: 9, Per: "1m", By: "header:X-User"}, {Path: "/", Requests: 1, Per: "1m", By: "address"}},
			Deny: []WebDoorDeny{{Path: "/admin/*", NotCountries: []string{"ch", "Germany"}}, {Path: "/*", Countries: []string{"KP"}}, {Path: "/*", LargerThanKB: 1, OrNoLength: true}}},
		"can invent":         {Limits: []WebDoorLimit{{Path: "/shop/*", Requests: 9, Per: "1m", By: "cookie:sid"}, {Path: "/shop/a", Requests: 9, Per: "1m"}}},
		"by must be":         {Limits: []WebDoorLimit{address, {Path: "/shop/*", Requests: 9, Per: "1m", By: "user"}}},
		"or cookie:NAME":     {Limits: []WebDoorLimit{address, {Path: "/shop/*", Requests: 9, Per: "1m", By: "header: "}}},
		"not a country":      {CountryFile: "x", Deny: []WebDoorDeny{{Path: "/", Countries: []string{"ZZ"}}}},
		"ip_country_file":    {Deny: []WebDoorDeny{{Path: "/", Countries: []string{"CH"}}}},
		"not both":           {CountryFile: "x", Deny: []WebDoorDeny{{Path: "/", Countries: []string{"CH"}, NotCountries: []string{"DE"}}}},
		"or_no_length needs": {Deny: []WebDoorDeny{{Path: "/", OrNoLength: true}}},
	} {
		got, err := c.WithDefaults()
		if want == "" {
			if err != nil || strings.Join(got.Deny[0].NotCountries, " ") != "CH DE" || c.Deny[0].NotCountries[0] != "ch" {
				t.Errorf("%v %+v", err, got.Deny)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	only, never := WebDoorDeny{Path: "/*", NotCountries: []string{"CH"}}, WebDoorDeny{Path: "/*", Countries: []string{"KP"}}
	event := NewSecurityEvent("web_door", "http_request", SeverityInfo, "")
	event.Details = map[string]any{"path": "/a", "method": "GET"}
	for country, want := range map[string][2]bool{"CH": {false, false}, "KP": {true, true}, "FR": {true, false}, "": {false, false}} {
		if got := [2]bool{only.Fits(event, country), never.Fits(event, country)}; got != want {
			t.Errorf("%q: %v", country, got)
		}
	}
}
