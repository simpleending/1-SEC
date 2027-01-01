package network

// Compares the country of an address with the countries that the operator does
// not expect. The country comes from the event, or from a file that the operator
// gives, because logs of networks and web servers hold only the address.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/1sec-project/1sec/internal/core"
)

const countryAlerts = 20 // different addresses of one country in an hour, then one for all

// GeoFence holds the chosen countries.
type GeoFence struct {
	blockedCountries map[string]bool
	allowedCountries map[string]bool
	mode             string
	places           *core.AddressCountries

	matched, untold atomic.Uint64
}

// CountryStatus shows what the check can see.
type CountryStatus struct {
	State   string `json:"state"`            // off, named_by_events or from_file
	Matched uint64 `json:"records_matched"`  // also repeated ones
	Untold  uint64 `json:"addresses_untold"` // beyond the limit of an hour
}

func (gf *GeoFence) status() CountryStatus {
	if gf == nil || !gf.active() {
		return CountryStatus{State: "off"}
	}
	s := CountryStatus{State: "named_by_events", Matched: gf.matched.Load(), Untold: gf.untold.Load()}
	if gf.places != nil {
		s.State = "from_file"
	}
	return s
}

// countryList reads "CN,RU" or a list. Names of countries work too.
func countryList(settings map[string]any, key string) (codes map[string]bool, unknown []string, err error) {
	codes = map[string]bool{}
	var words []string
	switch v := settings[key].(type) {
	case nil:
	case string:
		words = strings.Split(v, ",")
	case []any:
		for _, item := range v {
			word, ok := item.(string) // YAML reads NO as false
			if !ok {
				return nil, nil, fmt.Errorf("%s must hold country codes in quotes, such as \"NO\"", key)
			}
			words = append(words, word)
		}
	case []string:
		words = v
	default:
		return nil, nil, fmt.Errorf("%s must be a list of country codes", key)
	}
	for _, word := range words {
		if word = strings.TrimSpace(word); word == "" {
			continue
		}
		code := core.CountryCode(word)
		if code == "" {
			unknown = append(unknown, word)
			code = strings.ToUpper(word) // a tool may use a code of its own
		}
		codes[code] = true
	}
	return codes, unknown, nil
}

func NewGeoFence(settings map[string]interface{}) *GeoFence {
	gf, _, _ := readGeoFence(settings)
	return gf
}

func readGeoFence(settings map[string]any) (gf *GeoFence, warnings []string, err error) {
	gf = &GeoFence{mode: "block"}
	if raw, set := settings["geo_mode"]; set && raw != nil {
		mode, _ := raw.(string)
		if gf.mode = strings.ToLower(strings.TrimSpace(mode)); gf.mode != "block" && gf.mode != "allow" {
			gf.mode = "block" // as in earlier versions
			warnings = append(warnings, "geo_mode must be block or allow; it works as block now")
		}
	}
	for key, to := range map[string]*map[string]bool{"blocked_countries": &gf.blockedCountries, "allowed_countries": &gf.allowedCountries} {
		codes, unknown, wrong := countryList(settings, key)
		*to, err = codes, errors.Join(err, wrong)
		for _, word := range unknown {
			warnings = append(warnings, fmt.Sprintf("%s: %q is no country that 1-SEC knows", key, core.PlainText(word, 40)))
		}
	}
	unused, used := "allowed_countries", "blocked_countries"
	if gf.mode == "allow" {
		unused, used = used, unused
	}
	if lists := map[string]map[string]bool{"blocked_countries": gf.blockedCountries, "allowed_countries": gf.allowedCountries}; len(lists[unused]) > 0 && err == nil {
		warnings = append(warnings, fmt.Sprintf("%s does nothing with geo_mode: %s, which reads %s", unused, gf.mode, used))
	}
	slices.Sort(warnings)
	return gf, warnings, err
}

// countryFile is the file of this module, or the one that the sign-in history
// uses already.
func countryFile(cfg *core.Config) (string, error) {
	if raw, set := cfg.GetModuleSettings(ModuleName)["ip_country_file"]; set && raw != nil {
		file, ok := raw.(string)
		if !ok || strings.TrimSpace(file) == "" {
			return "", errors.New("ip_country_file must be a file path")
		}
		return file, nil
	}
	history, _ := cfg.GetModuleSettings("auth_fortress")["sign_in_history"].(map[string]any)
	file, _ := history["ip_country_file"].(string)
	return strings.TrimSpace(file), nil
}

func openGeoFence(cfg *core.Config) (*GeoFence, error) {
	gf, _, err := readGeoFence(cfg.GetModuleSettings(ModuleName))
	file, wrong := countryFile(cfg)
	if err = errors.Join(err, wrong); err == nil && file != "" && gf.active() {
		gf.places, err = core.ReadAddressCountries(file)
	}
	if err != nil {
		return nil, fmt.Errorf("modules.%s.settings: %w", ModuleName, err)
	}
	return gf, nil
}

// ValidateCountrySettings reads the settings and the file as the engine does.
func ValidateCountrySettings(cfg *core.Config) error {
	if !cfg.IsModuleEnabled(ModuleName) {
		return nil
	}
	_, err := openGeoFence(cfg)
	return err
}

// CountryWarnings names country settings that do less than they say.
func CountryWarnings(cfg *core.Config) []string {
	if !cfg.IsModuleEnabled(ModuleName) {
		return nil
	}
	gf, warnings, err := readGeoFence(cfg.GetModuleSettings(ModuleName))
	file, wrong := countryFile(cfg)
	if err != nil || wrong != nil {
		return nil // the error itself is shown
	}
	own, _ := cfg.GetModuleSettings(ModuleName)["ip_country_file"].(string)
	switch {
	case gf.active() && file == "":
		key := "blocked_countries"
		if gf.mode == "allow" {
			key = "allowed_countries"
		}
		warnings = append(warnings, key+" does nothing for the addresses in your logs without ip_country_file; only events that name a country are compared")
	case !gf.active() && own != "":
		warnings = append(warnings, "ip_country_file does nothing without blocked_countries, or allowed_countries with geo_mode: allow")
	}
	for n := range warnings {
		warnings[n] = "modules." + ModuleName + ".settings." + warnings[n]
	}
	return warnings
}

// active reports whether there is anything to compare with.
func (gf *GeoFence) active() bool {
	return gf.mode == "allow" && len(gf.allowedCountries) > 0 || gf.mode != "allow" && len(gf.blockedCountries) > 0
}

func (gf *GeoFence) IsBlockedCountry(country string) bool {
	if country = strings.ToUpper(strings.TrimSpace(country)); country == "" || !gf.active() {
		return false
	}
	if code := core.CountryCode(country); code != "" {
		country = code
	}
	if gf.mode == "allow" {
		return !gf.allowedCountries[country]
	}
	return gf.blockedCountries[country]
}

// checkCountry tells once an hour about an address of a country on the list.
// Connections that a firewall stopped, or that nothing answered, say nothing:
// the whole internet is scanned all day.
func (g *Guardian) checkCountry(event *core.SecurityEvent) {
	gf := g.geoFence
	if gf == nil || !gf.active() || stoppedByFirewall(event) || (event.Type == "network_connection" || event.Type == "network_flow") && unanswered(event) {
		return
	}
	address, outside := event.SourceIP, false
	country := ""
	for _, key := range []string{"country", "country_code", "geo_country"} {
		if country = getStringDetail(event, key); country != "" {
			break
		}
	}
	if country == "" && gf.places != nil {
		if !onInternet(address) && onInternet(event.DestIP) {
			address, outside = event.DestIP, true
		}
		country = gf.places.Country(address)
	}
	if !gf.IsBlockedCountry(country) {
		return
	}
	gf.matched.Add(1)
	country = core.PlainText(country, 60)
	if g.countries.count("address "+core.AddressKey(address)) > 1 {
		return
	}
	more := ""
	switch n := g.countries.count("country " + strings.ToUpper(country)); {
	case n > countryAlerts:
		gf.untold.Add(1)
		return
	case n == countryAlerts:
		more = " More addresses of this country are only counted for the rest of the hour."
	}
	what := fmt.Sprintf("Request from geo-blocked country %s (IP: %s).", country, address)
	if outside {
		// The address that a policy would block is our own computer here.
		observed := *event
		observed.ObservationOnly = true
		event = &observed
		what = fmt.Sprintf("%s exchanged data with %s, an address in %s, which your settings do not expect.", event.SourceIP, address, country)
	}
	g.raiseAlert(event, core.SeverityMedium, "Geo-Fence Violation", what+more, "geo_fence")
}
