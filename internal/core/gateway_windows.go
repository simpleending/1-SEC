package core

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// defaultGateways lists the routers this computer uses, or nothing when
// Windows does not answer.
func defaultGateways() []netip.Addr {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(15 << 10)
	for range 3 { // the list can grow between the two calls
		buffer := make([]uint64, size/8+1) // aligned for the structure
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil
		}
		var found []netip.Addr
		for adapter := first; adapter != nil; adapter = adapter.Next {
			for g := adapter.FirstGatewayAddress; g != nil; g = g.Next {
				if addr, ok := netip.AddrFromSlice(g.Address.IP()); ok {
					found = append(found, addr.Unmap())
				}
			}
		}
		return found
	}
	return nil
}
