package exposure

import (
	"cmp"
	"errors"
	"regexp"
	"strings"
)

var errVersion = errors.New("version cannot be compared")

func numeric(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// compareNumber handles any length without integer overflow.
func compareNumber(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func sign(n int) int {
	if n < 0 {
		return -1
	}
	if n > 0 {
		return 1
	}
	return 0
}

type comparer func(a, b string) (int, error)

// comparerFor returns nil when an ecosystem has no implemented ordering. Such
// components can still match an advisory's explicit version list.
func comparerFor(scope string) comparer {
	switch family(scope) {
	case "debian", "ubuntu":
		return compareDebian
	case "rhel", "rocky", "almalinux", "suse", "opensuse":
		return compareRPM
	case "alpine":
		return compareAPK
	case "go":
		return compareGoSemver
	case "npm", "crates.io":
		return compareSemver
	case "nuget":
		return compareNuGet
	case "pypi":
		return comparePEP440
	case "packagist":
		return compareComposer
	case "rubygems":
		return compareGem
	case "maven":
		return compareMaven
	case "firmware", "windows", "upstream", "macos":
		return compareDotted
	case "homebrew":
		return compareHomebrew
	}
	return nil
}

func compareDotted(a, b string) (int, error) {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for _, p := range append(append([]string(nil), x...), y...) {
		if !numeric(p) {
			return 0, errVersion
		}
	}
	return compareParts(x, y), nil
}

// compareHomebrew puts the revision of the formula, as in 3.4.1_2, behind the version.
func compareHomebrew(a, b string) (int, error) {
	x, xr, _ := strings.Cut(a, "_")
	y, yr, _ := strings.Cut(b, "_")
	n, err := compareDotted(x, y)
	if n != 0 || err != nil {
		return n, err
	}
	return compareDotted(cmp.Or(xr, "0"), cmp.Or(yr, "0"))
}

func compareParts(x, y []string) int {
	for i := 0; i < len(x) || i < len(y); i++ {
		p, q := "0", "0"
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if n := compareNumber(p, q); n != 0 {
			return n
		}
	}
	return 0
}

// --- Debian policy, section 5.6.12 ---

var debianVersion = regexp.MustCompile(`^(?:([0-9]+):)?([0-9A-Za-z.+~:-]+)$`)

func splitDebian(v string) (epoch, upstream, revision string, err error) {
	m := debianVersion.FindStringSubmatch(v)
	if m == nil {
		return "", "", "", errVersion
	}
	epoch, upstream, revision = m[1], m[2], "0"
	if i := strings.LastIndex(upstream, "-"); i >= 0 {
		upstream, revision = upstream[:i], upstream[i+1:]
	}
	if upstream == "" || upstream[0] < '0' || upstream[0] > '9' || revision == "" || epoch == "" && strings.Contains(upstream, ":") {
		return "", "", "", errVersion
	}
	return epoch, upstream, revision, nil
}

func debianOrder(s string, i int) int {
	if i >= len(s) || s[i] >= '0' && s[i] <= '9' {
		return 0
	}
	switch c := s[i]; {
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func digits(s string, i int) int {
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

func debianPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && digits(a, i) == i || j < len(b) && digits(b, j) == j {
			x, y := debianOrder(a, i), debianOrder(b, j)
			if x != y {
				return sign(x - y)
			}
			i, j = i+1, j+1
		}
		x, y := digits(a, min(i, len(a))), digits(b, min(j, len(b)))
		if n := compareNumber(a[min(i, len(a)):x], b[min(j, len(b)):y]); n != 0 {
			return n
		}
		i, j = x, y
	}
	return 0
}

func compareDebian(a, b string) (int, error) {
	ae, au, ar, err := splitDebian(a)
	if err != nil {
		return 0, err
	}
	be, bu, br, err := splitDebian(b)
	if err != nil {
		return 0, err
	}
	if n := compareNumber(ae, be); n != 0 {
		return n, nil
	}
	if n := debianPart(au, bu); n != 0 {
		return n, nil
	}
	return debianPart(ar, br), nil
}

// --- RPM epoch, version and release ---

var rpmVersion = regexp.MustCompile(`^(?:([0-9]+):)?([0-9A-Za-z._+~^]+)(?:-([0-9A-Za-z._+~^]+))?$`)

func rpmPart(a, b string) int {
	alnum := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	for a != "" || b != "" {
		for a != "" && !alnum(a[0]) && a[0] != '~' && a[0] != '^' {
			a = a[1:]
		}
		for b != "" && !alnum(b[0]) && b[0] != '~' && b[0] != '^' {
			b = b[1:]
		}
		at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if at || bt {
			if !at {
				return 1
			}
			if !bt {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ac, bc := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ac || bc {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ac:
				return 1
			case !bc:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		isNum := a[0] >= '0' && a[0] <= '9'
		segment := func(s string) int {
			n := 0
			for n < len(s) && alnum(s[n]) && (s[n] >= '0' && s[n] <= '9') == isNum {
				n++
			}
			return n
		}
		i, j := segment(a), segment(b)
		if j == 0 {
			if isNum {
				return 1
			}
			return -1
		}
		var n int
		if isNum {
			n = compareNumber(a[:i], b[:j])
		} else {
			n = strings.Compare(a[:i], b[:j])
		}
		if n != 0 {
			return n
		}
		a, b = a[i:], b[j:]
	}
	return sign(len(a) - len(b))
}

func compareRPM(a, b string) (int, error) {
	x, y := rpmVersion.FindStringSubmatch(a), rpmVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, errVersion
	}
	if n := compareNumber(x[1], y[1]); n != 0 {
		return n, nil
	}
	if n := rpmPart(x[2], y[2]); n != 0 {
		return n, nil
	}
	if x[3] == "" || y[3] == "" {
		// Equal versions with no release cannot establish the patch state.
		if x[3] != y[3] {
			return 0, errVersion
		}
		return 0, nil
	}
	return rpmPart(x[3], y[3]), nil
}

// --- Alpine ---

var (
	apkVersion = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)(?:-r([0-9]+))?$`)
	apkRank    = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
)

func compareAPK(a, b string) (int, error) {
	x, y := apkVersion.FindStringSubmatch(a), apkVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, errVersion
	}
	p, q := strings.Split(x[1], "."), strings.Split(y[1], ".")
	for i := 0; i < len(p) && i < len(q); i++ {
		n := compareNumber(p[i], q[i])
		if i > 0 && (p[i][0] == '0' || q[i][0] == '0') {
			n = strings.Compare(strings.TrimRight(p[i], "0"), strings.TrimRight(q[i], "0"))
		}
		if n != 0 {
			return n, nil
		}
	}
	if len(p) != len(q) {
		return sign(len(p) - len(q)), nil
	}
	if n := strings.Compare(x[2], y[2]); n != 0 {
		return n, nil
	}
	s, t := strings.Split(x[3], "_"), strings.Split(y[3], "_")
	for i := 1; i < len(s) || i < len(t); i++ {
		var sn, tn, sd, td string
		if i < len(s) {
			sn = strings.TrimRight(s[i], "0123456789")
			sd = s[i][len(sn):]
		}
		if i < len(t) {
			tn = strings.TrimRight(t[i], "0123456789")
			td = t[i][len(tn):]
		}
		if n := sign(apkRank[sn] - apkRank[tn]); n != 0 {
			return n, nil
		}
		if n := compareNumber(sd, td); n != 0 {
			return n, nil
		}
	}
	return compareNumber(x[4], y[4]), nil
}

// --- Semantic versions, including Go module versions ---

var semver = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+){0,2})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

func prerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		p, q := numeric(x[i]), numeric(y[i])
		n := 0
		switch {
		case p && q:
			n = compareNumber(x[i], y[i])
		case p:
			n = -1
		case q:
			n = 1
		default:
			n = strings.Compare(x[i], y[i])
		}
		if n != 0 {
			return n
		}
	}
	return sign(len(x) - len(y))
}

// Require three core components and nonempty identifiers for package SemVer.
var strictSemver = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func compareSemver(a, b string) (int, error) {
	for _, v := range []string{a, b} {
		m := strictSemver.FindStringSubmatch(v)
		if m == nil {
			return 0, errVersion
		}
		for _, id := range strings.Split(m[4], ".") {
			if len(id) > 1 && numeric(id) && id[0] == '0' {
				return 0, errVersion
			}
		}
	}
	return compareGoSemver(a, b)
}
func compareGoSemver(a, b string) (int, error) {
	x, y := semver.FindStringSubmatch(a), semver.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, errVersion
	}
	if n := compareParts(strings.Split(x[1], "."), strings.Split(y[1], ".")); n != 0 {
		return n, nil
	}
	return prerelease(x[2], y[2]), nil
}

var nuget = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){0,3})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

func compareNuGet(a, b string) (int, error) {
	x, y := nuget.FindStringSubmatch(strings.ToLower(a)), nuget.FindStringSubmatch(strings.ToLower(b))
	if x == nil || y == nil {
		return 0, errVersion
	}
	if n := compareParts(strings.Split(x[1], "."), strings.Split(y[1], ".")); n != 0 {
		return n, nil
	}
	return prerelease(x[2], y[2]), nil
}

// --- Python PEP 440. Local version labels are vendor builds and not ordered. ---

var pep440 = regexp.MustCompile(`^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]*))?(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]*))?(?:[-_.]?(dev)[-_.]?([0-9]*))?$`)

func comparePEP440(a, b string) (int, error) {
	x, y := pep440.FindStringSubmatch(strings.ToLower(a)), pep440.FindStringSubmatch(strings.ToLower(b))
	if x == nil || y == nil {
		return 0, errVersion
	}
	if n := compareNumber(x[1], y[1]); n != 0 {
		return n, nil
	}
	if n := compareParts(strings.Split(x[2], "."), strings.Split(y[2], ".")); n != 0 {
		return n, nil
	}
	// Order inside one release: dev, a, b, rc, final, post.
	phase := func(m []string) (int, string) {
		switch m[3] {
		case "a", "alpha":
			return 1, m[4]
		case "b", "beta":
			return 2, m[4]
		case "c", "rc", "pre", "preview":
			return 3, m[4]
		}
		if m[8] != "" && m[5] == "" && m[6] == "" {
			return 0, "0"
		}
		return 4, "0"
	}
	xp, xn := phase(x)
	yp, yn := phase(y)
	if xp != yp {
		return sign(xp - yp), nil
	}
	if n := compareNumber(xn, yn); n != 0 {
		return n, nil
	}
	flag := func(s ...string) int {
		for _, v := range s {
			if v != "" {
				return 1
			}
		}
		return 0
	}
	if n := flag(x[5], x[6]) - flag(y[5], y[6]); n != 0 {
		return n, nil
	}
	if n := compareNumber(x[5]+x[7], y[5]+y[7]); n != 0 {
		return n, nil
	}
	if n := flag(y[8]) - flag(x[8]); n != 0 {
		return n, nil
	}
	return compareNumber(x[9], y[9]), nil
}

// --- Composer tagged releases. Branch names have no order. ---

var composer = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+){0,3})(?:[-._]?(alpha|a|beta|b|rc|patch|pl|p)[-._]?([0-9]*))?$`)

func compareComposer(a, b string) (int, error) {
	x, y := composer.FindStringSubmatch(strings.ToLower(a)), composer.FindStringSubmatch(strings.ToLower(b))
	if x == nil || y == nil {
		return 0, errVersion
	}
	if n := compareParts(strings.Split(x[1], "."), strings.Split(y[1], ".")); n != 0 {
		return n, nil
	}
	rank := map[string]int{"alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "": 4, "patch": 5, "pl": 5, "p": 5}
	if n := sign(rank[x[2]] - rank[y[2]]); n != 0 {
		return n, nil
	}
	return compareNumber(x[3], y[3]), nil
}

// --- RubyGems ---

var gemVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$`)
var gemPart = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)

// gemPlatform is the part of a gem's file name that names the machine it was built for.
var gemPlatform = regexp.MustCompile(`-(java|jruby|dalvik\d*|ruby|((x86|x64|x86_64|i[3-6]86|arm|armv\d\w*|arm64|aarch64|universal|powerpc\w*|ppc64le|s390x|riscv64)-)?(linux|darwin|mingw|mswin|freebsd|openbsd|solaris|cygwin)[\w.-]*)$`)

func compareGem(a, b string) (int, error) {
	a, b = gemPlatform.ReplaceAllString(a, ""), gemPlatform.ReplaceAllString(b, "")
	if !gemVersion.MatchString(a) || !gemVersion.MatchString(b) {
		return 0, errVersion
	}
	a, b = strings.ReplaceAll(a, "-", ".pre."), strings.ReplaceAll(b, "-", ".pre.")
	x, y := gemPart.FindAllString(a, -1), gemPart.FindAllString(b, -1)
	for i := 0; i < len(x) || i < len(y); i++ {
		p, q := "0", "0"
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		pn, qn := numeric(p), numeric(q)
		n := 0
		switch {
		case pn && qn:
			n = compareNumber(p, q)
		case pn:
			n = 1
		case qn:
			n = -1
		default:
			n = strings.Compare(p, q)
		}
		if n != 0 {
			return n, nil
		}
	}
	return 0, nil
}
