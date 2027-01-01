package network

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func countryFileOf(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "countries.csv")
	// Invented: these ranges are for documentation and for tests of networks.
	text := "192.0.2.0,192.0.2.255,KP\n198.51.100.0,198.51.100.255,DE\n203.0.113.0,203.0.113.255,KP\n2001:db8::,2001:db8::ffff,KP\n10.0.0.0,10.255.255.255,ZZ\n"
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func countryGuard(t *testing.T, network, auth map[string]any) (*Guardian, *capturingPipeline) {
	t.Helper()
	cp := makeCapturingPipeline()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: network}
	if auth != nil {
		cfg.Modules["auth_fortress"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"sign_in_history": auth}}
	}
	g := New()
	if err := g.Start(t.Context(), nil, cp.pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Stop() })
	return g, cp
}

func record(kind, from, to string, details map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("test", kind, core.SeverityInfo, kind)
	e.SourceIP, e.DestIP = from, to
	for k, v := range details {
		e.Details[k] = v
	}
	return e
}

func fences(cp *capturingPipeline) (out []*core.Alert) {
	for _, a := range cp.alerts {
		if a.Type == "geo_fence" {
			out = append(out, a)
		}
	}
	return out
}

func TestCountryOfAnAddressFromTheFile(t *testing.T) {
	file := countryFileOf(t)
	inside := map[string]any{"dest_port": 443, "protocol": "tcp", "state": "SF"}
	for name, c := range map[string]struct {
		event *core.SecurityEvent
		tell  bool
	}{
		"web log":                            {record("http_request", "192.0.2.7", "", map[string]any{"path": "/"}), true},
		"web log, IPv6":                      {record("http_request", "2001:db8::7", "", map[string]any{"path": "/"}), true},
		"web log, IPv4 inside IPv6":          {record("http_request", "::ffff:192.0.2.7", "", nil), true},
		"sign-in":                            {record("login_attempt", "203.0.113.9", "", map[string]any{"username": "kim"}), true},
		"connection from there":              {record("network_connection", "192.0.2.7", "10.0.0.5", inside), true},
		"Zeek connection":                    {record("network_connection", "192.0.2.7", "10.0.0.5", map[string]any{"reported_by": "zeek", "state": "SF", "dest_port": 443, "protocol": "tcp"}), true},
		"connection to there":                {record("network_connection", "10.0.0.5", "192.0.2.7", inside), true},
		"flow to there":                      {record("network_flow", "10.0.0.5", "192.0.2.7", map[string]any{"reported_by": "netflow", "bytes_out": 5000, "bytes_in": 300}), true},
		"firewall let it through":            {record("network_connection", "192.0.2.7", "10.0.0.5", map[string]any{"firewall": "filterlog", "action": "pass", "dest_port": 443, "protocol": "tcp"}), true},
		"SSH record":                         {record("ssh_connection", "192.0.2.7", "10.0.0.5", nil), true},
		"the event names it":                 {record("http_request", "198.51.100.3", "", map[string]any{"country": "North Korea"}), true},
		"firewall stopped it":                {record("network_connection", "192.0.2.7", "10.0.0.5", map[string]any{"firewall": "filterlog", "action": "block", "dest_port": 22, "protocol": "tcp"}), false},
		"firewall stopped it on the way out": {record("network_connection", "10.0.0.5", "192.0.2.7", map[string]any{"firewall": "filterlog", "action": "block", "dest_port": 443, "protocol": "tcp"}), false},
		"firewall without a verdict":         {record("network_connection", "192.0.2.7", "10.0.0.5", map[string]any{"firewall": "netfilter", "dest_port": 22, "protocol": "tcp"}), false},
		"nobody answered":                    {record("network_connection", "192.0.2.7", "10.0.0.5", map[string]any{"reported_by": "zeek", "state": "S0", "dest_port": 22, "protocol": "tcp"}), false},
		"another country":                    {record("http_request", "198.51.100.3", "", nil), false},
		"the event names another one":        {record("http_request", "192.0.2.7", "", map[string]any{"country": "DE"}), false},
		"inside":                             {record("network_connection", "10.0.0.5", "10.0.0.6", inside), false},
		"not in the file":                    {record("http_request", "8.8.8.8", "", nil), false},
		"no address":                         {record("http_request", "", "", nil), false},
		"a name and no address":              {record("http_request", "printer.local", "", nil), false},
		"to another country":                 {record("network_connection", "10.0.0.5", "198.51.100.3", inside), false},
		"name server of another person":      {record("dns_query", "10.0.0.5", "198.51.100.3", map[string]any{"domain": "example.com"}), false},
	} {
		t.Run(name, func(t *testing.T) {
			g, cp := countryGuard(t, map[string]any{"blocked_countries": "kp, FR", "ip_country_file": file}, nil)
			for range 3 {
				if err := g.HandleEvent(c.event); err != nil {
					t.Fatal(err)
				}
			}
			if got := fences(cp); len(got) != map[bool]int{true: 1}[c.tell] {
				t.Fatalf("%d alerts", len(got))
			} else if c.tell && got[0].Severity != core.SeverityMedium {
				t.Fatal(got[0].Severity)
			} else if c.tell && c.event.SourceIP == "10.0.0.5" && !got[0].ObservationOnly {
				t.Fatal("a response could block our own computer")
			}
		})
	}
}

func TestAllowedCountries(t *testing.T) {
	g, cp := countryGuard(t, map[string]any{"geo_mode": "allow", "allowed_countries": []any{"Germany"}}, map[string]any{"ip_country_file": countryFileOf(t)})
	for _, from := range []string{"198.51.100.3", "192.0.2.7", "8.8.8.8", "10.0.0.5"} { // only the second is known to be elsewhere
		_ = g.HandleEvent(record("http_request", from, "", nil))
	}
	if got := fences(cp); len(got) != 1 || !strings.Contains(got[0].Description, "192.0.2.7") {
		t.Fatalf("%+v", got)
	}
	if s := g.geoFence.status(); s.State != "from_file" || s.Matched != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestManyAddressesOfOneCountry(t *testing.T) {
	g, cp := countryGuard(t, map[string]any{"blocked_countries": []any{"KP"}, "ip_country_file": countryFileOf(t)}, nil)
	for n := range 100 {
		_ = g.HandleEvent(record("http_request", fmt.Sprintf("192.0.2.%d", n+1), "", nil))
	}
	got := fences(cp)
	if s := g.geoFence.status(); len(got) != countryAlerts || !strings.Contains(got[countryAlerts-1].Description, "only counted") || s.Untold != 100-countryAlerts || s.Matched != 100 {
		t.Fatalf("%d alerts, %+v", len(got), s)
	}
}

func TestCountrySettings(t *testing.T) {
	file := countryFileOf(t)
	for name, c := range map[string]struct {
		network map[string]any
		auth    map[string]any
		warn    string
		wrong   string
	}{
		"nothing":               {},
		"no file":               {network: map[string]any{"blocked_countries": "CN"}, warn: "does nothing for the addresses in your logs"},
		"no file, allow":        {network: map[string]any{"geo_mode": "allow", "allowed_countries": "CN"}, warn: "allowed_countries does nothing for the addresses"},
		"file":                  {network: map[string]any{"blocked_countries": "CN", "ip_country_file": file}},
		"file of the sign-ins":  {network: map[string]any{"blocked_countries": "CN"}, auth: map[string]any{"ip_country_file": file}},
		"file and no countries": {network: map[string]any{"ip_country_file": file}, warn: "ip_country_file does nothing"},
		"wrong list for mode":   {network: map[string]any{"geo_mode": "allow", "blocked_countries": "CN", "ip_country_file": file}, warn: "blocked_countries does nothing with geo_mode: allow"},
		"unknown country":       {network: map[string]any{"blocked_countries": "Atlantis", "ip_country_file": file}, warn: `"Atlantis" is no country`},
		"unknown mode":          {network: map[string]any{"geo_mode": "deny", "blocked_countries": "CN", "ip_country_file": file}, warn: "geo_mode must be"},
		"Norway without quotes": {network: map[string]any{"blocked_countries": []any{false}}, wrong: "in quotes"},
		"number":                {network: map[string]any{"blocked_countries": 7}, wrong: "must be a list"},
		"missing file":          {network: map[string]any{"blocked_countries": "CN", "ip_country_file": file + "x"}, wrong: "ip_country_file"},
		"file is a number":      {network: map[string]any{"blocked_countries": "CN", "ip_country_file": 7}, wrong: "must be a file path"},
	} {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: c.network}
		cfg.Modules["auth_fortress"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"sign_in_history": c.auth}}
		err, warnings := ValidateCountrySettings(cfg), strings.Join(CountryWarnings(cfg), "\n")
		if (err != nil) != (c.wrong != "") || err != nil && !strings.Contains(err.Error(), c.wrong) || (warnings != "") != (c.warn != "") || !strings.Contains(warnings, c.warn) {
			t.Errorf("%s: error %v, warnings %q", name, err, warnings)
		}
		if g := New(); c.wrong != "" && g.Start(t.Context(), nil, makeCapturingPipeline().pipeline, cfg) == nil {
			t.Errorf("%s: the engine starts", name)
		}
	}
}
