package maildomain

import "testing"

func TestRegistered(t *testing.T) {
	for host, want := range map[string]string{
		"mail.shop.co.uk": "shop.co.uk", "shop.com": "shop.com", "A.B.Shop.Com.": "shop.com", "mine.github.io": "mine.github.io",
		"x.mine.github.io": "mine.github.io", "github.io": "github.io", "co.uk": "co.uk", "localhost": "", "": "", "..": "",
		"login.microsoft.com.evil.example": "evil.example", "city.gov.uk": "city.gov.uk",
	} {
		if got := Registered(host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}
