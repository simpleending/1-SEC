package core

import "net/netip"

// AddressKey names who is behind an address when things are counted. One
// customer gets a whole /64 of IPv6 and changes the address inside it at will.
func AddressKey(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	network, _ := a.WithZone("").Prefix(64)
	return network.String()
}
