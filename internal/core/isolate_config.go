package core

import (
	"errors"
	"fmt"
	"net/netip"
)

const maxIsolateManagement = 64

// IsolateConfig allows a person to cut this computer off the network with
// "1sec isolate". Nothing else uses it: no policy can isolate a computer.
type IsolateConfig struct {
	Allowed bool `yaml:"allowed"`
	// Management are the addresses and ranges that can still reach the computer.
	Management []string `yaml:"management,omitempty"`
}

// Kept reads the management addresses. A wide range would keep the attacker too.
func (c *IsolateConfig) Kept() (kept []netip.Prefix, err error) {
	if c == nil {
		return nil, nil
	}
	if len(c.Management) > maxIsolateManagement {
		return nil, fmt.Errorf("enforcement.isolate.management holds at most %d entries", maxIsolateManagement)
	}
	for _, entry := range c.Management {
		p, problem := ParseAddressRange(entry)
		switch a := p.Addr(); {
		case problem != nil:
			err = errors.Join(err, fmt.Errorf("enforcement.isolate.management: %w", problem))
		case a.IsUnspecified() || a.IsLoopback() || a.IsMulticast():
			err = errors.Join(err, fmt.Errorf("enforcement.isolate.management: %s is not the address of a computer on the network", p))
		case a.Is4() && p.Bits() < 16, a.Is6() && p.Bits() < 48:
			err = errors.Join(err, fmt.Errorf("enforcement.isolate.management: %s is too wide; use at most a /16 (IPv4) or a /48 (IPv6)", p))
		default:
			kept = append(kept, p.Masked())
		}
	}
	return kept, err
}
