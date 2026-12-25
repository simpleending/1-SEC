//go:build !linux && !windows

package core

import "net/netip"

// defaultGateways is unknown here; put the router in global_allow_list.
func defaultGateways() []netip.Addr { return nil }
