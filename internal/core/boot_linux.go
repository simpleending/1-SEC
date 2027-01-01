package core

import (
	"os"
	"strings"
)

// bootID changes each time the computer starts.
func bootID() string {
	data, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(data))
}
