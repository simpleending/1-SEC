package core

import (
	"encoding/hex"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// defaultGateways lists the routers this computer uses, or nothing when the
// kernel's route tables cannot be read.
func defaultGateways() []netip.Addr {
	v4, _ := os.ReadFile("/proc/net/route")
	v6, _ := os.ReadFile("/proc/net/ipv6_route")
	return append(gatewaysV4(string(v4)), gatewaysV6(string(v6))...)
}

func gatewaysV4(table string) (found []netip.Addr) {
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		if raw, err := hex.DecodeString(f[2]); err == nil && len(raw) == 4 {
			slices.Reverse(raw) // the kernel prints it as a little-endian number
			if addr := netip.AddrFrom4([4]byte(raw)); !addr.IsUnspecified() {
				found = append(found, addr)
			}
		}
	}
	return found
}

func gatewaysV6(table string) (found []netip.Addr) {
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) < 5 || f[1] != "00" || strings.Trim(f[0], "0") != "" {
			continue
		}
		if raw, err := hex.DecodeString(f[4]); err == nil && len(raw) == 16 {
			if addr := netip.AddrFrom16([16]byte(raw)); !addr.IsUnspecified() {
				found = append(found, addr)
			}
		}
	}
	return found
}
