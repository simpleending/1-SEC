package exposure

import (
	"net/url"
	"strings"
)

// namedLicenses are usual names that stand for one licence. A name that fits
// several, such as "BSD" or "Apache Software License", is not here.
var namedLicenses = func() map[string]string {
	out := map[string]string{}
	for line := range strings.Lines(`MIT: mit license, the mit license, the mit license mit, mit license mit, expat license, mit expat
		Apache-2.0: apache 2, apache 2 0, apache v2, apache v2 0, apache license 2 0, apache license v2, apache license v2 0, apache license version 2 0, apache 2 0 license, apache software license 2 0, apache software license version 2 0, the apache license version 2 0, the apache software license version 2 0, asl 2 0, the apache license 2 0
		BSD-3-Clause: bsd 3 clause, 3 clause bsd, bsd 3 clause license, 3 clause bsd license, the bsd 3 clause license, bsd 3 clause new or revised license, new bsd license, the new bsd license, revised bsd license, modified bsd license, bsd license 3
		BSD-2-Clause: bsd 2 clause, 2 clause bsd, bsd 2 clause license, 2 clause bsd license, the bsd 2 clause license, bsd 2 clause simplified license, simplified bsd license
		ISC: isc license, isc license iscl, the isc license
		MPL-2.0: mpl 2, mozilla public license 2 0, mozilla public license version 2 0, mozilla public license 2 0 mpl 2 0, mozilla public license v2 0
		MPL-1.1: mozilla public license 1 1, mozilla public license version 1 1, mozilla public license 1 1 mpl 1 1, mpl 1 1
		EPL-1.0: eclipse public license 1 0, eclipse public license v1 0, eclipse public license v 1 0, eclipse public license version 1 0, eclipse public license 1 0 epl 1 0
		EPL-2.0: eclipse public license 2 0, eclipse public license v2 0, eclipse public license v 2 0, eclipse public license version 2 0, eclipse public license 2 0 epl 2 0
		GPL-2.0-only: gnu general public license v2 gplv2
		GPL-2.0-or-later: gnu general public license v2 or later gplv2+, gplv2+
		GPL-3.0-only: gnu general public license v3 gplv3
		GPL-3.0-or-later: gnu general public license v3 or later gplv3+, gplv3+
		LGPL-2.0-only: gnu lesser general public license v2 lgplv2
		LGPL-2.0-or-later: gnu lesser general public license v2 or later lgplv2+, lgplv2+
		LGPL-3.0-only: gnu lesser general public license v3 lgplv3
		LGPL-3.0-or-later: gnu lesser general public license v3 or later lgplv3+, lgplv3+
		AGPL-3.0-only: gnu affero general public license v3
		AGPL-3.0-or-later: gnu affero general public license v3 or later agplv3+
		PSF-2.0: python software foundation license, psf license
		Unlicense: the unlicense, the unlicense unlicense
		BSL-1.0: boost software license 1 0 bsl 1 0, boost software license 1 0
		Zlib: zlib license, zlib libpng license
		CC0-1.0: cc0, cc0 1 0 universal, cc0 1 0 universal cc0 1 0 public domain dedication`) {
		id, names, _ := strings.Cut(strings.TrimSpace(line), ": ")
		for name := range strings.SplitSeq(names, ", ") {
			out[name] = id
		}
	}
	return out
}()

// vagueLicenses look like a name of the list and say too little.
var vagueLicenses = map[string]bool{"bsd": true, "apache": true, "gpl": true, "lgpl": true, "agpl": true, "gnu": true, "mpl": true, "epl": true, "psf": true, "cddl": true, "cc-by": true,
	"artistic": true, "python": true, "custom": true, "other": true, "none": true, "unknown": true, "various": true, "dual": true, "license": true, "copyright": true, "later": true, "newer": true, "above": true, "version": true}

// readLicense reads an SPDX expression or a usual name. It gives nil for
// everything that leaves a doubt.
func readLicense(text string) *license {
	if id := namedLicense(text); id != "" {
		return &license{name: id}
	}
	l := parseLicense(text)
	if l != nil && l.vague() {
		return nil
	}
	return l
}

func (l *license) vague() bool {
	for _, p := range l.parts {
		if p.vague() {
			return true
		}
	}
	return vagueLicenses[strings.ToLower(l.name)]
}

func namedLicense(text string) string {
	if len(text) > 200 {
		return ""
	}
	return namedLicenses[strings.Join(strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '+'
	}), " ")]
}

// licenseAddresses are pages that show one licence and nothing else.
var licenseAddresses = map[string]string{
	"opensource.org/licenses/mit": "MIT", "opensource.org/licenses/mit-license": "MIT", "opensource.org/license/mit": "MIT",
	"apache.org/licenses/license-2.0": "Apache-2.0", "opensource.org/licenses/apache-2.0": "Apache-2.0",
	"opensource.org/licenses/bsd-3-clause": "BSD-3-Clause", "opensource.org/licenses/bsd-2-clause": "BSD-2-Clause", "opensource.org/licenses/isc": "ISC",
	"mozilla.org/mpl/2.0": "MPL-2.0", "mozilla.org/en-us/mpl/2.0": "MPL-2.0", "opensource.org/licenses/mpl-2.0": "MPL-2.0",
	"eclipse.org/legal/epl-v10": "EPL-1.0", "eclipse.org/legal/epl-2.0": "EPL-2.0", "eclipse.org/legal/epl-v20": "EPL-2.0", "eclipse.org/org/documents/epl-v10": "EPL-1.0",
	"creativecommons.org/publicdomain/zero/1.0": "CC0-1.0", "unlicense.org": "Unlicense", "boost.org/license_1_0": "BSL-1.0",
}

// licenseAddress gives the licence that a well-known address shows, or "".
func licenseAddress(address string) string {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.RawQuery != "" {
		return ""
	}
	host := strings.TrimPrefix(strings.ToLower(u.Host), "www.")
	if host == "licenses.nuget.org" {
		if l := parseLicense(strings.Trim(u.Path, "/")); l != nil {
			return l.String()
		}
		return ""
	}
	at := strings.TrimRight(host+strings.ToLower(u.Path), "/")
	for _, end := range []string{".txt", ".html", ".php"} {
		at = strings.TrimSuffix(at, end)
	}
	return licenseAddresses[at]
}
