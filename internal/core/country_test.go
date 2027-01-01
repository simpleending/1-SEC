package core

import "testing"

func TestCountryCode(t *testing.T) {
	for name, want := range map[string]string{
		"United States": "US", "germany": "DE", " Czechia ": "CZ", "Côte d'Ivoire": "CI", "TÜRKIYE": "TR", "de": "DE", "RU": "RU",
		"Korea, Republic of": "KR", "": "", "Unknown": "", "Atlantis": "", "EU": "", "Germany, Berlin": "",
	} {
		if got := CountryCode(name); got != want {
			t.Errorf("CountryCode(%q) = %q, want %q", name, got, want)
		}
	}
	codes := map[string]bool{}
	for name, c := range countries() {
		codes[c.code] = true
		if len(c.code) != 2 || c.lat < -90 || c.lat > 90 || c.lon < -180 || c.lon > 180 || c.lat == 0 && c.lon == 0 {
			t.Errorf("bad record for %q: %+v", name, c)
		}
	}
	if len(codes) < 240 {
		t.Errorf("only %d countries", len(codes))
	}
}
