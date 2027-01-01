package iot

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const plcMAC, laptopMAC = "00:11:22:33:44:10", "00:11:22:33:44:66"

// claim is a record of ARP or DHCP: this hardware address has this IP address.
func claim(ip, mac string) *core.SecurityEvent {
	return event("device_connect", ip, "", "device_id", mac, "mac_address", mac, "protocol", "arp", "reported_by", "suricata")
}

// learnedByMAC has watched a controller and a laptop for a week. The attacker at
// .67 is a known partner of the laptop, but not of the controller.
func learnedByMAC(t *testing.T, folder string) (*Shield, *capturingPipeline, time.Time) {
	s, cp := startIn(t, folder, plantSettings)
	start := time.Now().Add(-8 * 24 * time.Hour)
	for day := range 8 {
		s.at(start.Add(time.Duration(day) * 24 * time.Hour))
		send(t, s, claim("10.20.0.10", plcMAC), claim("10.20.0.66", laptopMAC), modbus("10.20.0.2", "10.20.0.10", 3), modbus("10.20.0.2", "10.20.0.10", 16),
			modbus("10.20.0.67", "10.20.0.66", 16))
	}
	now := start.Add(8*24*time.Hour + time.Minute)
	s.at(now)
	return s, cp, now
}

// One packet claims an address. Whoever sends it, what was learned stays.
func TestClaimedAddressStaysSuspicious(t *testing.T) {
	other := "00:11:22:33:44:77" // never seen before
	for name, before := range map[string][]*core.SecurityEvent{
		"no claim":        {},
		"laptop claims":   {claim("10.20.0.10", laptopMAC)},
		"stranger claims": {claim("10.20.0.10", other)},
		"made-up claims":  {claim("10.20.0.10", "02:11:22:33:44:77")},
		"claimed twice":   {claim("10.20.0.10", laptopMAC), claim("10.20.0.10", other)},
		"and given back":  {claim("10.20.0.10", laptopMAC), claim("10.20.0.10", plcMAC)},
		"many addresses": func() (all []*core.SecurityEvent) {
			all = append(all, claim("10.20.0.10", laptopMAC))
			for i := range 3 * maxDeviceIPs {
				all = append(all, claim(fmt.Sprintf("10.20.3.%d", i), laptopMAC))
			}
			return all
		}(),
		"many addresses for the controller": func() (all []*core.SecurityEvent) {
			for i := range 3 * maxDeviceIPs {
				all = append(all, claim(fmt.Sprintf("10.20.3.%d", i), plcMAC))
			}
			return all
		}(),
	} {
		for _, restart := range []bool{false, true} {
			folder := t.TempDir()
			s, cp, _ := learnedByMAC(t, folder)
			send(t, s, before...)
			if restart {
				if err := s.Stop(); err != nil {
					t.Fatal(err)
				}
				s, cp = startIn(t, folder, plantSettings)
			}
			for _, partner := range []string{"10.20.0.66", "10.20.0.67"} { // both are strangers to the controller
				start := len(says(cp, "ot_new_contact"))
				send(t, s, modbus(partner, "10.20.0.10", 16))
				if got := says(cp, "ot_new_contact")[start:]; len(got) != 1 || !strings.HasPrefix(got[0], "HIGH A New Partner Changes") {
					t.Errorf("%s, restart %v: a write by %s gives %q", name, restart, partner, got)
				}
			}
			start := len(says(cp, "ot_new_contact"))
			send(t, s, modbus("10.20.0.2", "10.20.0.10", 16))
			if got := says(cp, "ot_new_contact")[start:]; len(got) != 0 {
				t.Errorf("%s, restart %v: the control room stays known: %q", name, restart, got)
			}
			if got := len(s.seen.devices); got > 2*maxDeviceIPs {
				t.Errorf("%s: %d devices", name, got)
			}
			sum := 0
			for _, d := range s.seen.devices {
				sum += len(d.Talks)
			}
			if sum != s.seen.talks {
				t.Errorf("%s: %d contacts, counted as %d", name, sum, s.seen.talks)
			}
		}
	}
}

func TestClaimedControllerAddressIsReported(t *testing.T) {
	s, cp, now := learnedByMAC(t, t.TempDir())
	send(t, s, claim("10.20.0.10", laptopMAC))
	s.at(now.Add(3 * time.Hour))
	send(t, s, claim("10.20.0.10", plcMAC))
	if got := says(cp, "device_address_twice"); len(got) != 1 || !strings.Contains(got[0], "10.20.0.10") {
		t.Fatalf("%q", got)
	}
}

// A controller that gets a new address keeps what was learned, and a spare part
// that gets the address of the old one is not a stranger to the control room.
func TestPlannedMovesStayQuiet(t *testing.T) {
	s, cp, _ := learnedByMAC(t, t.TempDir())
	send(t, s, claim("10.20.0.12", plcMAC), modbus("10.20.0.2", "10.20.0.12", 16), modbus("10.20.0.2", "10.20.0.10", 16),
		claim("10.20.0.10", "00:11:22:33:44:88"), modbus("10.20.0.2", "10.20.0.10", 16), modbus("10.20.0.2", "10.20.0.12", 16))
	if got := append(says(cp, "ot_new_contact"), says(cp, "device_address_twice")...); len(got) != 0 {
		t.Fatalf("%q", got)
	}
}
