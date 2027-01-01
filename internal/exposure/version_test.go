package exposure

import (
	"strings"
	"testing"
)

// Each line is in rising order, except where = joins equal versions. The
// examples follow each packaging system's own published rules.
func TestVersionOrder(t *testing.T) {
	for scope, lines := range map[string][]string{
		"debian": {
			"1.0~rc1-1 1.0-1 1.0-1+deb12u1 1.0-1+deb12u2 1.0-2 1.0+dfsg-1 1.0.1-1 1:0.5-1",
			"9.9-1 9.10-1", "1.2.3=1.2.3-0", "2.36-9+deb12u4 2.36-9+deb12u10", "1.0a-1 1.0+-1",
		},
		"rhel": {
			"1.0~rc1-1 1.0-1 1.0-1.el9 1.0-1.el9_4 1.0-2.el9 1.0^git1-1 1.0.1-1 1:0.1-1",
			"5.14.0-427.el9 5.14.0-427.13.1.el9_4 5.14.0-1000.el9", "1.0a-1 1.0.1-1", "1.05-1=1.5-1", "1_0-1=1.0-1",
			"1.0^-1 1.0^20260101-1 1.0.1-1",
		},
		"alpine": {
			"1.2_alpha1-r0 1.2_beta2-r0 1.2_pre1-r0 1.2_rc1-r0 1.2-r0 1.2-r1 1.2-r10 1.2_p1-r0 1.2a-r0 1.2.1-r0 1.10-r0",
			"3.0.9-r2 3.0.12-r0", "1.01-r0 1.1-r0",
		},
		"go": {
			"v1.2.3-0.20260101000000-abcdefabcdef v1.2.3-rc.1 v1.2.3 v1.2.4 v1.10.0", "1.2=v1.2.0", "v2.0.0+incompatible=v2.0.0",
		},
		"npm": {
			"1.0.0-alpha 1.0.0-alpha.1 1.0.0-alpha.beta 1.0.0-beta 1.0.0-beta.2 1.0.0-beta.11 1.0.0-rc.1 1.0.0 1.0.1", "1.0.0+a=1.0.0+b",
		},
		"nuget": {
			"1.0.0-Alpha=1.0.0-alpha", "1.0.0-beta.2 1.0.0-beta.10 1.0.0 1.0.0.1 1.0.1", "1.0=1.0.0.0",
		},
		"pypi": {
			"1.0.dev1 1.0a1.dev1 1.0a1 1.0a2 1.0b1 1.0rc1 1.0 1.0.post1.dev1 1.0.post1 1.0.1 1.10 1!0.1",
			"1.0=1.0.0", "1.0c1=1.0rc1", "1.0-alpha-1=1.0a1", "1.0-1=1.0.post1", "v2.0=2.0",
		},
		"packagist": {"1.0.0-alpha1 1.0.0-beta2 1.0.0-RC1 1.0.0 1.0.0-p1 1.0.0-p2 1.0.1", "v1.2=1.2.0.0"},
		"rubygems":  {"1.0.a 1.0.b1 1.0.b10 1.0.rc1 1.0 1.0.1 1.10", "1.0=1.0.0", "2.0.0-1 2.0.0"},
		"maven": {
			"1-alpha-1 1-beta 1-milestone-2 1-rc1 1-snapshot 1 1-sp 1-foo 1-foo2 1-foo10 1-1 1.1", "1.ga=1", "1-ga=1.0", "1_0=1", "1.final=1.0.0", "1.release=1",
			"1-a1=1-alpha-1", "1.0-alpha1=1.0-ALPHA1", "1.foo=1-foo", "1.0.0-foo.0.0=1-foo", "1.0.0-0.0.0=1", "1-sp-1 1-ga-1", "1-ga.1 1-sp.1", "1-cr2=1-rc2",
			"2.9.10.3 2.9.10.4 2.9.10.8 2.10.0", "31.1-jre 32.0.0-android 32.0.0-jre 32.0.1-jre", "4.1.99.Final 4.1.100.Final", "5.3.0.RELEASE=5.3", "r06 r09", "1.K 1.7", "1.0.0-M1 1.0.0-RC1 1.0.0",
		},
		"macos":    {"15.6 15.6.1 26.0", "1.0=1.0.0"},
		"homebrew": {"3.4.1 3.4.1_1 3.4.1_10 3.4.2", "3.4=3.4.0_0"},
		"windows":  {"10.0.19045.999 10.0.19045.4000 10.0.22000", "1.0=1.0.0"},
	} {
		compare := comparerFor(scope)
		check := func(a, b string, want int) {
			t.Helper()
			if got, err := compare(a, b); err != nil || got != want {
				t.Errorf("%s: %s against %s is %d, %v; want %d", scope, a, b, got, err, want)
			}
		}
		for _, line := range lines {
			if equal := strings.Split(line, "="); len(equal) == 2 {
				check(equal[0], equal[1], 0)
				check(equal[1], equal[0], 0)
				continue
			}
			order := strings.Fields(line)
			for i, a := range order {
				for j, b := range order {
					check(a, b, sign(i-j))
				}
			}
		}
		for _, bad := range []string{"", "latest", "1.0 or later", "1..0"} {
			if scope == "debian" || scope == "rhel" || scope == "maven" { // these accept repeated dots, and RPM accepts words
				break
			}
			if n, err := compare(bad, "1.0.0"); err == nil {
				t.Errorf("%s: %q was compared: %d", scope, bad, n)
			}
		}
	}
	for _, bad := range []string{"", "latest", "${spring.version}", "[1,2)", "1.0 or later"} {
		if _, err := compareMaven(bad, "1.0"); err == nil {
			t.Errorf("maven: %q was compared", bad)
		}
	}
	if comparerFor("unheard-of") != nil {
		t.Error("an unknown system has an order")
	}
	if _, err := compareRPM("1.0", "1.0-1"); err == nil {
		t.Error("a missing release was treated as known")
	}
	if _, err := comparePEP440("1.0+cpu", "1.0"); err == nil {
		t.Error("a vendor build was given an order")
	}
}

func TestSeverityFromVector(t *testing.T) {
	for vector, want := range map[string]struct {
		score float64
		band  string
	}{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": {9.8, "critical"},
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": {10, "critical"},
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": {7.8, "high"},
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": {7.5, "high"},
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": {6.1, "medium"},
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": {5.9, "medium"},
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": {5.4, "medium"},
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": {1.6, "low"},
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": {0, "none"},
		"7.2": {7.2, "high"},
	} {
		if got, ok := cvss3(vector); !ok || got != want.score || severityBand(got) != want.band {
			t.Errorf("%s is %v %s, %v; want %v", vector, got, severityBand(got), ok, want)
		}
	}
	for _, bad := range []string{"", "11", "-1", "NaN", "CVSS:2.0/AV:N", "CVSS:3.1/AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if got, ok := cvss3(bad); ok {
			t.Errorf("%q was scored %v", bad, got)
		}
	}
}
