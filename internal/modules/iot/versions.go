package iot

// Version ranges as vendors write them in CSAF advisories: "vers:intdot/<4.7",
// "vers:all/*", "<=v6.79", ">=6.309|<6.334". Two versions are compared only when
// both are numbers with dots, after a leading V. Everything else is unsure, and
// the caller says "unknown" then, because a wrong guess could hide a device.
//
// Sources: CSAF 2.0, section 3.1.2.3.2 (OASIS, docs.oasis-open.org/csaf/csaf/v2.0)
// and the VERS text it refers to (github.com/package-url/vers-spec).

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"
)

type certainty int

const (
	no certainty = iota
	unsure
	sure
)

// versionMatch says how closely a statement fits a version. A closer statement
// counts more: "all versions are affected" and "4.7 is fixed" can stand together.
type versionMatch int

const (
	matchNo versionMatch = iota
	matchUnsure
	matchAll
	matchRange
	matchExact
)

const maxRangeParts = 64

var versRange = regexp.MustCompile(`^vers:[a-z0-9.+-]{1,64}/`)

// readVersion reads "V4.7.1" as 4, 7, 1.
func readVersion(text string) ([]uint64, bool) {
	text = strings.TrimSpace(text)
	if len(text) > 0 && (text[0] == 'v' || text[0] == 'V') {
		text = text[1:]
	}
	parts := strings.Split(text, ".")
	if len(text) > 100 || len(parts) > 10 {
		return nil, false
	}
	numbers := make([]uint64, len(parts))
	for i, part := range parts {
		if strings.Trim(part, "0123456789") != "" {
			return nil, false
		}
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, false
		}
		numbers[i] = n
	}
	return numbers, true
}

// compareVersions gives -1, 0 or 1. finer is 1 when a only adds parts to b, as
// 4.7.1 does to 4.7, and -1 the other way round. A vendor who writes "4.7" can
// mean all of 4.7.x.
func compareVersions(a, b []uint64) (order, finer int) {
	at := func(v []uint64, i int) uint64 {
		if i < len(v) {
			return v[i]
		}
		return 0
	}
	for i := range max(len(a), len(b)) {
		if order = cmp.Compare(at(a, i), at(b, i)); order == 0 {
			continue
		}
		if i >= len(b) {
			finer = 1
		} else if i >= len(a) {
			finer = -1
		}
		return order, finer
	}
	return 0, 0
}

func sameVersion(text, other string) versionMatch {
	if text == other {
		return matchExact
	}
	a, okA := readVersion(text)
	b, okB := readVersion(other)
	if !okA || !okB {
		return matchUnsure
	}
	switch order, finer := compareVersions(a, b); {
	case order == 0:
		return matchExact
	case finer != 0:
		return matchUnsure
	}
	return matchNo
}

// inVersionRange reports whether the version lies in the range.
func inVersionRange(text, version string) versionMatch {
	text = strings.TrimSpace(text)
	text = text[len(versRange.FindString(text)):]
	if text == "*" {
		return matchAll
	}
	have, ok := readVersion(version)
	parts := strings.Split(text, "|")
	if !ok || len(parts) > maxRangeParts {
		return matchUnsure
	}
	type limit struct {
		lower bool
		fits  certainty
	}
	var limits []limit
	var last []uint64
	excluded, equal, equals := no, no, 0
	for _, part := range parts {
		part = strings.TrimSpace(part)
		operator := part[:len(part)-len(strings.TrimLeft(part, "<>=!"))]
		bound, ok := readVersion(part[len(operator):])
		if !ok {
			return matchUnsure
		}
		if last != nil {
			if order, _ := compareVersions(last, bound); order >= 0 {
				return matchUnsure // not in rising order, so the pairs are not clear
			}
		}
		last = bound
		order, finer := compareVersions(have, bound)
		// "4.7.1" against "<=4.7", and "4.7" against "<4.7.3", can mean both.
		fits := func(yes bool) certainty {
			switch {
			case finer < 0, finer > 0 && (operator == "<=" || operator == ">" || operator == "" || operator == "=" || operator == "!="):
				return unsure
			case yes:
				return sure
			}
			return no
		}
		switch operator {
		case "", "=":
			equal, equals = max(equal, fits(order == 0)), equals+1
		case "!=":
			excluded = max(excluded, fits(order == 0))
		case "<":
			limits = append(limits, limit{false, fits(order < 0)})
		case "<=":
			limits = append(limits, limit{false, fits(order <= 0)})
		case ">":
			limits = append(limits, limit{true, fits(order > 0)})
		case ">=":
			limits = append(limits, limit{true, fits(order >= 0)})
		default:
			return matchUnsure
		}
	}
	if equal == sure {
		return matchExact
	}
	inside := equal
	if len(limits) == 0 && equals == 0 {
		inside = sure // only exclusions: all but these
	}
	for i := 0; i < len(limits); i++ {
		fits := limits[i].fits
		if limits[i].lower && i+1 < len(limits) && !limits[i+1].lower {
			i++
			fits = min(fits, limits[i].fits)
		}
		inside = max(inside, fits)
	}
	switch inside = min(inside, sure-excluded); inside {
	case sure:
		return matchRange
	case unsure:
		return matchUnsure
	}
	return matchNo
}
