package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// remoteSeat gives the address from which a person works over SSH. sudo removes
// the variable from the environment, so on Linux the parent programs are asked too.
func remoteSeat() netip.Addr { return seatFrom(os.Getenv, "/proc", os.Getppid()) }

func seatFrom(env func(string) string, proc string, parent int) netip.Addr {
	if seat := sshAddress(env("SSH_CONNECTION")); seat.IsValid() {
		return seat
	}
	for range 64 {
		if parent <= 1 {
			break
		}
		folder := filepath.Join(proc, strconv.Itoa(parent))
		data, _ := os.ReadFile(filepath.Join(folder, "environ"))
		for entry := range strings.SplitSeq(string(data), "\x00") {
			if value, ok := strings.CutPrefix(entry, "SSH_CONNECTION="); ok {
				if seat := sshAddress(value); seat.IsValid() {
					return seat
				}
			}
		}
		stat, err := os.ReadFile(filepath.Join(folder, "stat"))
		if err != nil {
			break
		}
		// "pid (name) state parent ...", and the name can hold spaces and brackets
		fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		if len(fields) < 2 {
			break
		}
		if parent, err = strconv.Atoi(fields[1]); err != nil {
			break
		}
	}
	return netip.Addr{}
}

// sshAddress reads the first of "client port server port".
func sshAddress(connection string) netip.Addr {
	client, _, _ := strings.Cut(strings.TrimSpace(connection), " ")
	addr, err := netip.ParseAddr(client)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}
