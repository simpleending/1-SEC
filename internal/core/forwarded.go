package core

import (
	"fmt"
	"net/netip"
	"strings"
)

const maxForwarded = 50

// TrustedProxies are the addresses whose word about the visitor counts. Anybody
// can write an X-Forwarded-For line, so without this list only the address of
// the connection itself is a fact.
type TrustedProxies []netip.Prefix

// ReadTrustedProxies reads addresses and ranges such as 10.0.0.0/8.
func ReadTrustedProxies(list []string) (TrustedProxies, error) {
	if len(list) > 200 {
		return nil, fmt.Errorf("trusted_proxies may list at most 200 entries")
	}
	var out TrustedProxies
	for _, text := range list {
		text = strings.TrimSpace(text)
		network, err := netip.ParsePrefix(text)
		if err != nil {
			address, wrong := netip.ParseAddr(text)
			if wrong != nil {
				return nil, fmt.Errorf("trusted_proxies: %q is no address and no range such as 10.0.0.0/8", PlainText(text, 60))
			}
			network = netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen())
		}
		if network.Bits() == 0 {
			return nil, fmt.Errorf("trusted_proxies: %s would trust everybody", network)
		}
		out = append(out, network.Masked())
	}
	return out, nil
}

// Trusts tells whether the text is the address of a trusted proxy.
func (t TrustedProxies) Trusts(address string) bool {
	at, ok := webAddress(address)
	return ok && t.trust(at)
}

func (t TrustedProxies) trust(address netip.Addr) bool {
	for _, network := range t {
		if network.Contains(address) {
			return true
		}
	}
	return false
}

// Visitor finds who sent a request. peer is the other end of the connection,
// forwarded the list that the proxies wrote, the nearest one last. It walks back
// from the peer while the address belongs to a trusted proxy, so the invented
// part at the front of the list is never reached. An entry that is no address
// ends the search with nobody. So does a proxy that names no visitor at all: it
// would be wrong to take the proxy for the visitor.
func (t TrustedProxies) Visitor(peer string, forwarded []string) string {
	at, ok := webAddress(peer)
	if !ok {
		return ""
	}
	var list []string
	for _, line := range forwarded {
		list = append(list, strings.Split(line, ",")...)
	}
	if len(list) == 0 && t.trust(at) {
		return ""
	}
	for i := len(list) - 1; i >= 0 && i >= len(list)-maxForwarded && t.trust(at); i-- {
		if at, ok = webAddress(list[i]); !ok {
			return ""
		}
	}
	return at.String()
}

// webAddress reads an address with or without a port.
func webAddress(text string) (netip.Addr, bool) {
	text = strings.Trim(strings.TrimSpace(text), `"`)
	if at, err := netip.ParseAddrPort(text); err == nil {
		return at.Addr().Unmap().WithZone(""), true
	}
	address, err := netip.ParseAddr(strings.Trim(text, "[]"))
	return address.Unmap().WithZone(""), err == nil
}
