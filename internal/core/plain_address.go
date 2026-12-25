package core

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var hostInURL = regexp.MustCompile(`(//(?:[^/\s"'<>@]{0,200}@)?)(\[[0-9A-Fa-f:.]{2,45}\]|(?:0[xX][0-9A-Fa-f]+|\d+)(?:\.(?:0[xX][0-9A-Fa-f]+|\d+)){0,3})([:/?#\s"'<>\\]|$)`)

// PlainAddresses writes every address after "//" the usual way. Browsers and
// servers also read http://[::ffff:7f00:1], http://2130706433 and
// http://0x7f.1 as 127.0.0.1, which is how checks for inner addresses are
// passed.
func PlainAddresses(text string) string {
	if !strings.Contains(text, "//") {
		return text
	}
	return hostInURL.ReplaceAllStringFunc(text, func(found string) string {
		m := hostInURL.FindStringSubmatch(found)
		plain := plainIPv4(m[2])
		if plain == "" {
			return found
		}
		return m[1] + plain + m[3]
	})
}

func plainIPv4(host string) string {
	if inner, ok := strings.CutPrefix(host, "["); ok {
		a, err := netip.ParseAddr(strings.TrimSuffix(inner, "]"))
		if err != nil {
			return ""
		}
		b := a.As16()
		switch {
		case a.Is4In6():
			return a.Unmap().String()
		case a == netip.IPv6Loopback():
			return "127.0.0.1"
		case strings.HasPrefix(a.StringExpanded(), "0064:ff9b:0000:0000:0000:0000:"): // translated by the network
			return netip.AddrFrom4([4]byte(b[12:])).String()
		}
		return ""
	}
	parts := strings.Split(host, ".")
	var value uint64
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 0, 64) // 0x is base 16, a leading 0 is base 8
		last := i == len(parts)-1
		if err != nil || !last && n > 255 || last && n >= 1<<(8*(4-uint(i))) {
			return ""
		}
		if last {
			value = value<<(8*(4-uint(i))) | n
		} else {
			value = value<<8 | n
		}
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}).String()
}
